// SPDX-License-Identifier: LGPL-2.1-or-later

//! The varlinkctl bridge helper: varlinkctl hands us one end of a
//! socketpair on fd 3 and the bridge URL, we dial the varlink-httpd
//! with varlink-http-client and copy bytes in both directions.

use std::io;
use std::os::fd::BorrowedFd;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use log::{debug, warn};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixStream;
use tokio::signal::unix::{SignalKind, signal};
use varlink_http_client::{Client, Url, VarlinkStream};

// Time to wait until a close needs to be complete before giving up.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
// Time to wait for the whole connection setup: TCP/vsock connect, TLS
// handshake, auth token generation (a hung ssh-agent) and the
// WebSocket upgrade.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Our half of the close handshake, bounded so a stuck peer cannot
/// hang the exit.
async fn close_ws(ws: &mut VarlinkStream) {
    match tokio::time::timeout(CLOSE_TIMEOUT, ws.close()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("WebSocket close failed: {e:#}"),
        Err(_) => warn!("timed out closing WebSocket"),
    }
}

/// fd3 with a reset reported as `BrokenPipe`, so that there is a single
/// error kind for "varlinkctl is gone".
struct Fd3(UnixStream);

impl AsyncRead for Fd3 {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // We get an ECONNRESET from the kernel if varlinkctl exits
        // while data we wrote to fd3 is still unread on its end. It
        // does mean the pipe is broken, so we map this error to
        // BrokenPipe (which normally can only happen on write) so that
        // we can differentiate between "fd3 pipe broken" and the
        // WebSocket, which can also report ECONNRESET
        // (copy_bidirectional() will not tell us which end of the
        // connection caused the error).
        Pin::new(&mut self.0).poll_read(cx, buf).map_err(|e| {
            if e.kind() == io::ErrorKind::ConnectionReset {
                io::Error::new(io::ErrorKind::BrokenPipe, e)
            } else {
                e
            }
        })
    }
}

impl AsyncWrite for Fd3 {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Forward data between fd3 and the WebSocket in both directions until
/// both sides have closed or we get SIGINT/SIGTERM. The WebSocket is
/// closed in any case, also when the proxy fails.
///
/// Whichever side closes first, the other is drained until it closes
/// too. The end of fd3 is passed on as a half-close, so that the peer
/// can still send what it has, e.g. the reply to piped input of an
/// upgraded call. varlinkctl closes fd3 and then sends SIGTERM, so a
/// peer that never closes is cut short by the signal branch.
///
/// A peer that keeps sending after the half-close, like a streaming
/// call, may also get us there before the signal does: with nobody left
/// on fd3 the next write to it fails, or the read if varlinkctl left
/// replies unread. That is a normal end as well.
async fn run_proxy(mut ws: VarlinkStream, fd3: UnixStream) -> Result<()> {
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut fd3 = Fd3(fd3);

    let result = tokio::select! {
        r = tokio::io::copy_bidirectional(&mut fd3, &mut ws) => match r {
            Ok((up, down)) => {
                debug!("done after {up} bytes fd3 -> WebSocket, {down} bytes back");
                Ok(())
            }
            // copy_bidirectional() does not say which side failed, but
            // this kind can only be fd3: WsByteStream never returns it
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                debug!("fd3 is gone, closing WebSocket");
                Ok(())
            }
            Err(e) => Err(e).context("proxy"),
        },
        _ = sigint.recv() => {
            debug!("SIGINT, closing WebSocket");
            Ok(())
        }
        _ = sigterm.recv() => {
            debug!("SIGTERM, closing WebSocket");
            Ok(())
        }
    };
    close_ws(&mut ws).await;
    result
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    let listen_fds: i32 = std::env::var("LISTEN_FDS")
        .context("LISTEN_FDS is not set")?
        .parse()
        .context("LISTEN_FDS is not a valid integer")?;
    if listen_fds != 1 {
        bail!("LISTEN_FDS must be 1, got {listen_fds}");
    }

    // XXX: once https://github.com/systemd/systemd/issues/40640 is implemented
    // we can remove the env_url and this confusing match
    let env_url = std::env::var("VARLINK_BRIDGE_URL").ok();
    let arg_url = std::env::args().nth(1);
    let bridge_url = match (env_url, arg_url) {
        (Some(_), Some(_)) => bail!("cannot set both VARLINK_BRIDGE_URL and argv[1]"),
        (None, None) => bail!("bridge URL required via VARLINK_BRIDGE_URL or argv[1]"),
        (Some(url), None) | (None, Some(url)) => url,
    };
    let bridge_url: Url = bridge_url.parse().context("parsing the bridge URL")?;

    // Safety: fd 3 is passed to us via the sd_listen_fds() protocol.
    let fd3 = unsafe { BorrowedFd::borrow_raw(3) };
    rustix::io::fcntl_getfd(fd3).context("fd 3 is not valid (LISTEN_FDS protocol error?)")?;
    // We are called by systemds "varlinkctl" which monitors fd3 and
    // if that closes immediately kills us. The implication of this is
    // that closing it too early can lead to us getting killed before
    // we had a chance to e.g. print a "connection failed" or similar
    // messages. So we never take ownership of fd3 itself (it stays
    // open until the OS closes it at process exit) and work on a
    // duplicate instead. This guarantees varlinkctl cannot see EOF
    // (and SIGTERM us) before any error output has reached stderr or
    // any cleanup has happened.
    let fd3 = fd3.try_clone_to_owned().context("duplicating fd 3")?;
    let fd3 = std::os::unix::net::UnixStream::from(fd3);
    fd3.set_nonblocking(true)?;
    let fd3 = UnixStream::from_std(fd3)?;

    let client = Client::from_env()?;
    let ws = tokio::time::timeout(CONNECT_TIMEOUT, client.connect(&bridge_url))
        .await
        .with_context(|| format!("timed out connecting to {bridge_url:?}"))??;

    run_proxy(ws, fd3).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message;
    use varlink_http_client::BoxedStream;
    use varlink_http_client::ws::WsByteStream;

    type ServerWs = WebSocketStream<tokio::net::TcpStream>;

    /// Wire `run_proxy` up against an in-process WebSocket server.
    ///
    /// Returns the server end of the WebSocket, our end of the fd3
    /// socketpair and the running proxy task.
    async fn proxy_fixture() -> (ServerWs, UnixStream, tokio::task::JoinHandle<Result<()>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(tcp).await.unwrap()
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (ws, _) =
            tokio_tungstenite::client_async(format!("ws://{addr}/"), Box::new(tcp) as BoxedStream)
                .await
                .unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        let proxy = tokio::spawn(run_proxy(WsByteStream::new(ws), theirs));
        (accept.await.unwrap(), ours, proxy)
    }

    /// Bulk uploads must survive a peer that reads slower than fd3
    /// delivers (this killed the poll()-based implementation with
    /// an unhandled `WouldBlock`).
    #[tokio::test]
    async fn test_run_proxy_bulk_upload_backpressure() {
        let (mut ws, ours, proxy) = proxy_fixture().await;
        let server = tokio::spawn(async move {
            // stall so the client's kernel send buffer fills up
            tokio::time::sleep(Duration::from_millis(500)).await;
            let mut received = Vec::new();
            // ends with the client's reply to our close frame
            while let Some(msg) = ws.next().await {
                match msg.unwrap() {
                    // the end of the upload, nothing to send back
                    Message::Binary(data) if data.is_empty() => ws.close(None).await.unwrap(),
                    Message::Binary(data) => received.extend_from_slice(&data),
                    _ => {}
                }
            }
            received
        });

        // patterned so lost/duplicated/reordered frames are detected
        let payload: Vec<u8> = (0..16 * 1024 * 1024)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let (_ours_read, mut ours_write) = ours.into_split();
        ours_write.write_all(&payload).await.unwrap();
        // EOF is passed on, the server closes and run_proxy returns
        drop(ours_write);

        proxy.await.unwrap().expect("run_proxy failed");
        assert!(server.await.unwrap() == payload, "payload mismatch");
    }

    /// Bulk downloads must survive fd3 backpressure: frames the WebSocket
    /// library has already buffered internally must still be delivered
    /// once fd3 drains (this stalled a poll()-based implementation,
    /// where userspace-buffered frames are invisible to `poll()`).
    #[tokio::test]
    async fn test_run_proxy_bulk_download_backpressure() {
        const PAYLOAD_LEN: usize = 16 * 1024 * 1024;
        const CHUNK: usize = 64 * 1024;

        // patterned so lost/duplicated/reordered frames are detected
        let payload: Vec<u8> = (0..PAYLOAD_LEN)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let expected = payload.clone();

        let (mut ws, ours, proxy) = proxy_fixture().await;
        let server = tokio::spawn(async move {
            for chunk in payload.chunks(CHUNK) {
                ws.send(Message::Binary(chunk.to_vec().into()))
                    .await
                    .unwrap();
            }
            // idle until the client is done, then close
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(&msg, Message::Binary(data) if data.is_empty()) {
                    ws.close(None).await.unwrap();
                }
            }
        });

        // let the proxy run into fd3 backpressure while the server floods
        tokio::time::sleep(Duration::from_millis(500)).await;

        let (mut ours_read, ours_write) = ours.into_split();
        let mut received = vec![0u8; PAYLOAD_LEN];
        tokio::time::timeout(Duration::from_secs(30), ours_read.read_exact(&mut received))
            .await
            .expect("timed out reading download (frames stranded?)")
            .expect("read download");
        assert!(received == expected, "downloaded payload differs");

        // EOF is passed on, the server closes and run_proxy returns
        drop(ours_write);
        proxy.await.unwrap().expect("run_proxy failed");
        server.await.unwrap();
    }

    /// The end of fd3 must not end the other direction: a peer that
    /// only answers once its input is over, like a service that got
    /// its request piped in, still gets its reply through.
    #[tokio::test]
    async fn test_run_proxy_half_close_keeps_the_reply() {
        let (mut ws, mut ours, proxy) = proxy_fixture().await;
        let server = tokio::spawn(async move {
            let mut received = Vec::new();
            loop {
                match ws.next().await.unwrap().unwrap() {
                    Message::Binary(data) if data.is_empty() => break,
                    Message::Binary(data) => received.extend_from_slice(&data),
                    other => panic!("unexpected message {other:?}"),
                }
            }
            ws.send(Message::Binary(b"late reply".to_vec().into()))
                .await
                .unwrap();
            ws.close(None).await.unwrap();
            while ws.next().await.is_some() {}
            received
        });

        ours.write_all(b"request").await.unwrap();
        ours.shutdown().await.unwrap();
        let mut reply = Vec::new();
        ours.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"late reply");

        proxy.await.unwrap().expect("run_proxy failed");
        assert_eq!(server.await.unwrap(), b"request");
    }

    /// A peer that keeps sending no matter what, like a streaming call,
    /// until it gets the close frame. Returns if it saw the half-close.
    fn spawn_streaming_server(mut ws: ServerWs) -> tokio::task::JoinHandle<bool> {
        tokio::spawn(async move {
            let mut got_end_of_input = false;
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            loop {
                tokio::select! {
                    msg = ws.next() => match msg {
                        Some(Ok(Message::Binary(data))) if data.is_empty() => {
                            got_end_of_input = true;
                        }
                        // the loop only ends with the close frame
                        Some(Ok(Message::Close(_))) => break,
                        other => panic!("unexpected message {other:?}"),
                    },
                    _ = tick.tick() => {
                        ws.send(Message::Binary(b"more".to_vec().into()))
                            .await
                            .unwrap();
                    }
                }
            }
            // reading on is what sends our reply to the close frame
            while ws.next().await.is_some() {}
            got_end_of_input
        })
    }

    /// A peer that ignores the half-close and keeps sending, like a
    /// streaming call, runs the proxy into a write on an fd3 that nobody
    /// reads anymore. That must end in a clean close and exit 0, and not
    /// in a "Broken pipe" error.
    #[tokio::test]
    async fn test_run_proxy_fd3_gone_while_peer_keeps_sending() {
        let (ws, ours, proxy) = proxy_fixture().await;
        let server = spawn_streaming_server(ws);

        drop(ours);

        proxy.await.unwrap().expect("run_proxy failed");
        assert!(server.await.unwrap(), "server never got the half-close");
    }

    /// varlinkctl going away with replies it never read, as on Ctrl-C
    /// in a streaming call, resets fd3 instead of just ending it. That
    /// must end in a clean close and exit 0 as well, and not in a
    /// "Connection reset by peer" error.
    #[tokio::test]
    async fn test_run_proxy_fd3_reset_with_unread_replies() {
        let (ws, mut ours, proxy) = proxy_fixture().await;
        let server = spawn_streaming_server(ws);

        let mut chunk = [0u8; 4];
        ours.read_exact(&mut chunk).await.unwrap();
        // the kernel only resets when there is unread data on fd3
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(ours);

        proxy.await.unwrap().expect("run_proxy failed");
        // no half-close here, a reset ends both directions at once
        server.await.unwrap();
    }

    /// An error of the proxy must not just drop the connection, the
    /// peer still gets a close frame.
    #[tokio::test]
    async fn test_run_proxy_error_still_closes_the_websocket() {
        let (mut ws, _ours, proxy) = proxy_fixture().await;
        let server = tokio::spawn(async move {
            // not allowed on a varlink connection, the proxy fails on it
            ws.send(Message::Text("bad".into())).await.unwrap();
            let mut got_close = false;
            while let Some(msg) = ws.next().await {
                if matches!(msg, Ok(Message::Close(_))) {
                    got_close = true;
                }
            }
            got_close
        });

        proxy.await.unwrap().expect_err("run_proxy must fail");
        assert!(server.await.unwrap(), "server never got a close frame");
    }

    /// When the peer closes first the proxy must pass the EOF on to fd3,
    /// answer the close handshake (instead of just dropping the
    /// connection) once fd3 is closed as well, and exit 0.
    #[tokio::test]
    async fn test_run_proxy_peer_close_first() {
        let (mut ws, mut ours, proxy) = proxy_fixture().await;
        let server = tokio::spawn(async move {
            ws.send(Message::Binary(b"hello".to_vec().into()))
                .await
                .unwrap();
            ws.close(None).await.unwrap();
            // drain until the client's close reply (or connection loss)
            let mut got_close_reply = false;
            while let Some(msg) = ws.next().await {
                if matches!(msg, Ok(Message::Close(_))) {
                    got_close_reply = true;
                }
            }
            got_close_reply
        });

        let mut hello = Vec::new();
        ours.read_to_end(&mut hello).await.unwrap();
        assert_eq!(hello, b"hello");
        // like varlinkctl, close fd3 once the peer is gone
        drop(ours);

        proxy.await.unwrap().expect("run_proxy failed");
        assert!(server.await.unwrap(), "server never got a close reply");
    }
}
