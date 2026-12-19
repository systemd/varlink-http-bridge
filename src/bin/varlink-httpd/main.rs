// SPDX-License-Identifier: LGPL-2.1-or-later

// Reduced-feature builds leave some shared auth plumbing unused; the
// default build still gets full dead-code checking.
#![cfg_attr(not(feature = "sshauth"), allow(dead_code))]

use anyhow::{Context, bail};
use async_stream::stream;
use axum::{
    Extension, Router,
    body::Body,
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::FutureExt as _;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use listenfd::ListenFd;
use log::{debug, error, info, warn};
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileTypeExt;
use std::pin::pin;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::signal;
use tokio::sync::watch;
use tokio_vsock::VsockListener;
use tower::{Layer as _, ServiceExt as _};
use varlink_http_bridge::TlsChannelBinding;
use varlink_http_bridge::sysconf::CredentialsLoader;
use varlink_http_bridge::tls;
use varlink_http_bridge::url::Url;
use zlink::varlink_service::Proxy;

mod auth_api_key;
#[cfg(feature = "sshauth")]
mod auth_ssh;
#[cfg(feature = "sshauth")]
mod import_ssh;
mod openapi;
mod tls_cert;
mod tunnel_dialout;
mod tunnel_listener;
mod ws_framing;

use ws_framing::VarlinkFramer;

#[cfg(feature = "sshauth")]
use auth_ssh::create_ssh_authenticator;
#[derive(Debug)]
struct AppError {
    status: StatusCode,
    message: String,
}

impl AppError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn bad_gateway(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            message: message.into(),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        // the message quotes the request
        error!("{:?}", self.message);
        let body = axum::Json(json!({ "error": self.message }));
        (self.status, body).into_response()
    }
}

impl From<zlink::Error> for AppError {
    fn from(e: zlink::Error) -> Self {
        use zlink::varlink_service;
        let mut message = None;
        let status = match &e {
            zlink::Error::SocketRead
            | zlink::Error::SocketWrite
            | zlink::Error::UnexpectedEof
            | zlink::Error::Io(..) => StatusCode::BAD_GATEWAY,
            zlink::Error::VarlinkService(owned) => match owned.inner() {
                varlink_service::Error::InvalidParameter { .. }
                | varlink_service::Error::ExpectedUpgrade => StatusCode::BAD_REQUEST,
                varlink_service::Error::ExpectedMore => {
                    message = Some(
                        "This method requires the varlink 'more' flag. \
                         Use ?more=true to enable streaming."
                            .to_string(),
                    );
                    StatusCode::BAD_REQUEST
                }
                varlink_service::Error::MethodNotFound { .. }
                | varlink_service::Error::InterfaceNotFound { .. } => StatusCode::NOT_FOUND,
                varlink_service::Error::MethodNotImplemented { .. } => StatusCode::NOT_IMPLEMENTED,
                varlink_service::Error::PermissionDenied => StatusCode::FORBIDDEN,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            },
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self {
            status,
            message: message.unwrap_or(e.to_string()),
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: e.to_string(),
        }
    }
}

impl From<serde_json::Error> for AppError {
    fn from(e: serde_json::Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: e.to_string(),
        }
    }
}

/// Method call with dynamic method name and parameters for the POST `/call/{method}` route.
#[derive(Debug, Serialize)]
struct DynMethod<'m> {
    method: &'m str,
    parameters: Option<&'m HashMap<String, Value>>,
}

/// Successful reply parameters from a dynamic varlink call.
#[derive(Debug, Default, Deserialize)]
struct DynReply<'r>(#[serde(borrow)] Option<HashMap<&'r str, Value>>);

impl IntoResponse for DynReply<'_> {
    fn into_response(self) -> Response {
        axum::Json(self.0).into_response()
    }
}

/// Error reply from a dynamic varlink call (non-standard errors only; standard
/// `org.varlink.service.*` errors are caught earlier by zlink).
#[derive(Debug, Deserialize)]
struct DynReplyError<'e> {
    error: &'e str,
    #[serde(default)]
    parameters: Option<HashMap<&'e str, Value>>,
}

impl From<DynReplyError<'_>> for AppError {
    fn from(e: DynReplyError<'_>) -> Self {
        let message = match e.parameters {
            Some(params) => format!("{}: {params:?}", e.error),
            None => e.error.to_string(),
        };
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message,
        }
    }
}

/// A well-formed service name, which is also the file name of its socket.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ServiceName(String);

impl ServiceName {
    /// Parses `name`, which has to be a varlink interface name. Returns a
    /// "bad request" error if it is not.
    fn parse(name: &str) -> Result<Self, AppError> {
        // see https://varlink.org/Interface-Definition (interface_name there)
        static RE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^[A-Za-z]([-]*[A-Za-z0-9])*(\.[A-Za-z0-9]([-]*[A-Za-z0-9])*)+$").unwrap()
        });
        if !RE.is_match(name) {
            return Err(AppError::bad_request(format!(
                "invalid socket name (must be a valid varlink interface name): {name}"
            )));
        }
        Ok(Self(name.to_string()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ServiceName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The name of one provider of a service, which is also the file name of its
/// socket in the directory of the service.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
struct ProviderName(String);

impl ProviderName {
    /// Parses `name`, which has to be a plain file name. Returns a "bad
    /// request" error if it is not.
    fn parse(name: &str) -> Result<Self, AppError> {
        static RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,254}$").unwrap());
        if !RE.is_match(name) {
            return Err(AppError::bad_request(format!(
                "invalid provider name (must start with a letter, a digit or '_' \
                 and have only letters, digits, '.', '_' and '-' after that): {name}"
            )));
        }
        Ok(Self(name.to_string()))
    }
}

impl std::fmt::Display for ProviderName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a request is for: a service, or one provider of a service that has
/// several of them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ServiceAddress {
    /// The service that is meant.
    service: ServiceName,
    /// The provider of the service that is meant, if it has several.
    provider: Option<ProviderName>,
}

impl ServiceAddress {
    /// Parses the name of the service and the `?provider=` of the query.
    fn parse(service: &str, params: &HashMap<String, String>) -> Result<Self, AppError> {
        Ok(Self {
            service: ServiceName::parse(service)?,
            provider: params
                .get("provider")
                .map(|provider| ProviderName::parse(provider))
                .transpose()?,
        })
    }

    fn service(&self) -> &ServiceName {
        &self.service
    }

    fn provider(&self) -> Option<&ProviderName> {
        self.provider.as_ref()
    }

    /// Returns the query string that selects the provider, empty if there is
    /// none.
    fn query(&self) -> String {
        self.provider
            .as_ref()
            .map(|provider| format!("?provider={provider}"))
            .unwrap_or_default()
    }
}

/// Returns what `select` makes of the entries of `dir`, sorted by the names
/// of the entries. An entry for which it returns `None` is left out. Symlinks
/// are followed.
async fn list_directory<T>(
    dir: &str,
    select: impl Fn(&str, &std::fs::Metadata) -> Option<T>,
) -> std::io::Result<Vec<T>> {
    let mut selected = Vec::new();
    let mut entries = tokio::fs::read_dir(dir).await?;

    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        // we cannot reuse entry() here, we need fs::metadata() so
        // that it follows symlinks. Skip entries where metadata fails to avoid
        // a single bad entry bringing down the entire service.
        let Ok(metadata) = tokio::fs::metadata(&path).await else {
            continue;
        };
        if let Some(name) = path.file_name().and_then(|fname| fname.to_str())
            && let Some(item) = select(name, &metadata)
        {
            selected.push((name.to_string(), item));
        }
    }
    selected.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(selected.into_iter().map(|(_, item)| item).collect())
}

/// A service as `GET /services` lists it.
#[derive(Debug, Serialize)]
struct ListedService {
    /// The name of the service.
    name: String,
    /// The names of its providers, if it is a service that has several.
    #[serde(skip_serializing_if = "Option::is_none")]
    providers: Option<Vec<ProviderName>>,
}

enum VarlinkSockets {
    SocketDir { dirfd: OwnedFd },
    SingleSocket { dirfd: OwnedFd, name: String },
}

impl VarlinkSockets {
    fn from_path(path: &str) -> anyhow::Result<Self> {
        let metadata = std::fs::metadata(path).with_context(|| format!("failed to stat {path}"))?;
        if metadata.is_dir() {
            Self::from_socket_dir(path)
        } else if metadata.file_type().is_socket() {
            Self::from_socket(path)
        } else {
            bail!("path {path} is neither a directory nor a socket")
        }
    }

    fn from_socket_dir(dir_path: &str) -> anyhow::Result<Self> {
        let dir_file =
            std::fs::File::open(dir_path).with_context(|| format!("failed to open {dir_path}"))?;
        Ok(VarlinkSockets::SocketDir {
            dirfd: OwnedFd::from(dir_file),
        })
    }

    fn from_socket(socket_path: &str) -> anyhow::Result<Self> {
        let path = std::path::Path::new(socket_path);
        let socket_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("cannot extract socket name from {socket_path}"))?;
        let dir_path = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("cannot extract parent directory from {socket_path}"))?;
        let dir_file = std::fs::File::open(dir_path)
            .with_context(|| format!("failed to open parent directory {}", dir_path.display()))?;

        Ok(VarlinkSockets::SingleSocket {
            dirfd: OwnedFd::from(dir_file),
            name: socket_name.to_string(),
        })
    }

    /// Returns the path of the directory `dirfd`.
    fn dir_path(dirfd: &OwnedFd) -> String {
        format!("/proc/self/fd/{}", dirfd.as_raw_fd())
    }

    /// Returns the path of `service` in the directory `dirfd`.
    fn service_path(dirfd: &OwnedFd, service: &ServiceName) -> String {
        format!("{}/{service}", Self::dir_path(dirfd))
    }

    /// Returns the path to connect to for `address`.
    fn resolve_socket(&self, address: &ServiceAddress) -> Result<String, AppError> {
        let name = address.service();
        match self {
            VarlinkSockets::SocketDir { dirfd } => {
                let path = Self::service_path(dirfd, name);
                Ok(match address.provider() {
                    Some(provider) => format!("{path}/{provider}"),
                    None => path,
                })
            }
            VarlinkSockets::SingleSocket {
                dirfd,
                name: expected,
            } => {
                if address.provider().is_some() {
                    return Err(AppError::bad_request(
                        "?provider= is not supported when a single socket is served",
                    ));
                }
                if name.as_str() == expected {
                    Ok(Self::service_path(dirfd, name))
                } else {
                    Err(AppError::bad_gateway(format!(
                        "socket '{name}' not available (only '{expected}' is available)"
                    )))
                }
            }
        }
    }

    /// Returns the error to answer with when connecting to `address` failed
    /// with `error`, `path` is what [`Self::resolve_socket`] returned for it.
    /// It tells if the service has providers and none was named, or the
    /// other way around, or if it has no provider of that name, and is
    /// `error` otherwise.
    async fn connect_error(
        &self,
        address: &ServiceAddress,
        path: &str,
        error: AppError,
    ) -> AppError {
        let VarlinkSockets::SocketDir { dirfd } = self else {
            return error;
        };
        let service = address.service();
        let Ok(metadata) = tokio::fs::metadata(Self::service_path(dirfd, service)).await else {
            return error;
        };
        match (metadata.is_dir(), address.provider()) {
            (true, None) => AppError::bad_request(format!(
                "service '{service}' has several providers, name one with ?provider= \
                 (GET /services lists them)"
            )),
            (false, Some(_)) => AppError::bad_request(format!(
                "service '{service}' has no providers, ?provider= cannot be used with it"
            )),
            (true, Some(provider)) => {
                // the same rule as in list_providers(), so that what is not
                // listed there is not found here
                let is_provider = tokio::fs::metadata(path)
                    .await
                    .is_ok_and(|metadata| metadata.file_type().is_socket());
                if is_provider {
                    error
                } else {
                    AppError::not_found(format!(
                        "service '{service}' has no provider '{provider}' \
                         (GET /services lists them)"
                    ))
                }
            }
            (false, None) => error,
        }
    }

    /// Returns the services. A directory is a service that has several
    /// providers.
    async fn list_sockets(&self) -> Result<Vec<ListedService>, AppError> {
        match self {
            VarlinkSockets::SocketDir { dirfd } => {
                let entries = list_directory(&Self::dir_path(dirfd), |name, metadata| {
                    let has_providers = metadata.is_dir();
                    if !metadata.file_type().is_socket() && !has_providers {
                        return None;
                    }
                    let service = ServiceName::parse(name).ok()?;
                    Some((service, has_providers))
                })
                .await?;

                let mut services = Vec::new();
                for (service, has_providers) in entries {
                    let providers = if has_providers {
                        match Self::list_providers(dirfd, &service).await {
                            Ok(providers) => Some(providers),
                            // nothing in it can be reached either
                            Err(e) => {
                                warn!(
                                    "not listing service '{service}': \
                                     cannot list its providers: {e}"
                                );
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    services.push(ListedService {
                        name: service.to_string(),
                        providers,
                    });
                }
                Ok(services)
            }
            VarlinkSockets::SingleSocket { name, .. } => Ok(vec![ListedService {
                name: name.clone(),
                providers: None,
            }]),
        }
    }

    /// Returns the providers of `service`, which is a directory in `dirfd`.
    async fn list_providers(
        dirfd: &OwnedFd,
        service: &ServiceName,
    ) -> std::io::Result<Vec<ProviderName>> {
        list_directory(&Self::service_path(dirfd, service), |name, metadata| {
            if !metadata.file_type().is_socket() {
                return None;
            }
            let provider = ProviderName::parse(name).ok();
            if provider.is_none() {
                // such a socket cannot be reached, so tell the operator
                warn!("ignoring socket {name:?} of service '{service}': not a valid provider name");
            }
            provider
        })
        .await
    }
}

type VarlinkConns =
    HashMap<ServiceAddress, Arc<tokio::sync::Mutex<zlink::tokio::unix::Connection>>>;

/// Per-HTTP-connection cache of varlink unix socket connections.
///
/// Created once when an HTTP connection is accepted
/// and shared across all requests on that connection.  When the HTTP
/// connection closes the cache is dropped, closing the varlink sockets.
///
/// Also carries the optional TLS channel binding for SSH-based auth.
#[derive(Clone)]
struct VarlinkConnCache {
    conns: Arc<tokio::sync::Mutex<VarlinkConns>>,
    tls_channel_binding: Option<TlsChannelBinding>,
}

impl VarlinkConnCache {
    fn new(tls_channel_binding: Option<TlsChannelBinding>) -> Self {
        Self {
            conns: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            tls_channel_binding,
        }
    }
}

/// The stream of a transport, implemented once per transport and peer
/// address type.
trait ConnectedIo<A> {
    /// Logs the new connection and returns the cache its requests share.
    fn connect_info(&self, addr: &A) -> VarlinkConnCache;
}

impl ConnectedIo<std::net::SocketAddr> for tokio::net::TcpStream {
    fn connect_info(&self, addr: &std::net::SocketAddr) -> VarlinkConnCache {
        info!("New connection from {addr}");
        VarlinkConnCache::new(None)
    }
}

async fn get_varlink_connection(
    address: &ServiceAddress,
    state: &AppState,
    conn_cache: &VarlinkConnCache,
) -> Result<Arc<tokio::sync::Mutex<zlink::tokio::unix::Connection>>, AppError> {
    let varlink_socket_path = state.varlink_sockets.resolve_socket(address)?;

    let mut cache = conn_cache.conns.lock().await;
    if let Some(conn) = cache.get(address) {
        debug!("Reusing varlink connection for: {varlink_socket_path}");
        return Ok(conn.clone());
    }

    debug!("Creating varlink connection for: {varlink_socket_path}");
    let connection = match zlink::tokio::unix::connect(&varlink_socket_path).await {
        Ok(connection) => Arc::new(tokio::sync::Mutex::new(connection)),
        Err(e) => {
            return Err(state
                .varlink_sockets
                .connect_error(address, &varlink_socket_path, e.into())
                .await);
        }
    };
    cache.insert(address.clone(), connection.clone());
    Ok(connection)
}

fn log_tls_connection<S>(stream: &tls::Stream<S>, addr: &impl std::fmt::Display) {
    match tls::peer_certificate(stream) {
        Some(cert) => info!(
            "New TLS connection from {addr}, client cert: {}",
            cert.subject()
        ),
        None => info!("New TLS connection from {addr}, no client cert"),
    }
}

/// Perform a TLS handshake on an already-accepted stream.
async fn tls_accept<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    config: &TlsConfig,
    stream: S,
) -> anyhow::Result<tls::Stream<S>> {
    // Per handshake so a CA that changed on disk applies to new connections
    // without restarting the listener.
    let client_cas = config.client_trust.as_ref().map(|trust| trust.cas());
    config.acceptor.accept(client_cas.as_deref(), stream).await
}

/// TLS wrapper for any `axum::serve::Listener`. Performs handshakes concurrently
/// so a slow or stalled client cannot block other connections. A background task
/// accepts raw connections and spawns a task per handshake; completed TLS streams
/// are delivered through an mpsc channel.
struct AsyncTlsListener<L: axum::serve::Listener> {
    local_addr: L::Addr,
    receiver: tokio::sync::mpsc::Receiver<(tls::Stream<L::Io>, L::Addr)>,
}

impl<L> AsyncTlsListener<L>
where
    L: axum::serve::Listener + Send + 'static,
    L::Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    L::Addr: Clone + Send + std::fmt::Display + 'static,
{
    fn new(mut inner: L, config: TlsConfig) -> std::io::Result<Self> {
        let local_addr = inner.local_addr()?;
        let (tx, rx) = tokio::sync::mpsc::channel(256);

        tokio::spawn(async move {
            loop {
                let (stream, addr) = inner.accept().await;
                let tx = tx.clone();
                let config = config.clone();
                tokio::spawn(async move {
                    let handshake = tls_accept(&config, stream);
                    match tokio::time::timeout(config.handshake_timeout, handshake).await {
                        Ok(Ok(tls_stream)) => {
                            if tx.send((tls_stream, addr)).await.is_err() {
                                warn!("TLS listener receiver dropped");
                            }
                        }
                        Ok(Err(e)) => warn!("TLS handshake from {addr}: {e:#}"),
                        Err(_) => warn!(
                            "TLS handshake from {addr}: nothing in {:?}, dropping the connection",
                            config.handshake_timeout
                        ),
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            receiver: rx,
        })
    }
}

impl<L> axum::serve::Listener for AsyncTlsListener<L>
where
    L: axum::serve::Listener + Send + 'static,
    L::Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    L::Addr: Clone + Send + 'static,
{
    type Io = tls::Stream<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        self.receiver
            .recv()
            .await
            .expect("TLS accept loop terminated unexpectedly")
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local_addr.clone())
    }
}

struct PlainListener {
    inner: TcpListener,
}

impl axum::serve::Listener for PlainListener {
    type Io = tokio::net::TcpStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        varlink_http_bridge::listen::accept_and_configure(&self.inner).await
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

impl<S> ConnectedIo<std::net::SocketAddr> for tls::Stream<S> {
    fn connect_info(&self, addr: &std::net::SocketAddr) -> VarlinkConnCache {
        log_tls_connection(self, addr);
        VarlinkConnCache::new(Some(tls::channel_binding(self)))
    }
}

impl ConnectedIo<tokio_vsock::VsockAddr> for tokio_vsock::VsockStream {
    fn connect_info(&self, peer: &tokio_vsock::VsockAddr) -> VarlinkConnCache {
        info!("New vsock connection from CID {}", peer.cid());
        VarlinkConnCache::new(None)
    }
}

impl<S> ConnectedIo<tokio_vsock::VsockAddr> for tls::Stream<S> {
    fn connect_info(&self, peer: &tokio_vsock::VsockAddr) -> VarlinkConnCache {
        info!("New TLS vsock connection from CID {}", peer.cid());
        VarlinkConnCache::new(Some(tls::channel_binding(self)))
    }
}

/// How long a client may take to send the headers of a request. The wait
/// for the next request on a kept-alive connection counts too.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves `app` on `listener` until the shutdown signal, then waits for
/// the open connections to finish their request.
//
// TODO: go back to axum::serve with axum 0.9, see TODO.md
//
// This and handle_connection() are WithGracefulShutdown::run() and
// handle_connection() of axum 0.8.9, which cannot set the hyper timer:
// https://github.com/tokio-rs/axum/blob/axum-v0.8.9/axum/src/serve/mod.rs#L267-L416
// That code is Copyright (c) 2019 axum Contributors, MIT license, see
// https://github.com/tokio-rs/axum/blob/axum-v0.8.9/axum/LICENSE
// The differences to it:
// - the timer, as in axum 0.9, and a timeout the tests can shorten
// - HTTP/1 only, the protocol detection of the auto builder has no timeout
// - the connect info is set here, an IncomingStream for a make service
//   cannot be built outside of axum
async fn serve<L>(mut listener: L, app: Router, header_read_timeout: Duration)
where
    L: axum::serve::Listener,
    L::Io: ConnectedIo<L::Addr>,
{
    let (signal_tx, signal_rx) = watch::channel(());
    tokio::spawn(async move {
        shutdown_signal().await;
        debug!("received graceful shutdown signal. Telling tasks to shutdown");
        drop(signal_rx);
    });

    let (close_tx, close_rx) = watch::channel(());

    loop {
        let (io, remote_addr) = tokio::select! {
            conn = listener.accept() => conn,
            () = signal_tx.closed() => {
                debug!("signal received, not accepting new connections");
                break;
            }
        };

        handle_connection::<L>(
            &app,
            header_read_timeout,
            &signal_tx,
            &close_rx,
            io,
            &remote_addr,
        );
    }

    drop(close_rx);
    drop(listener);

    debug!(
        "waiting for {} task(s) to finish",
        close_tx.receiver_count()
    );
    close_tx.closed().await;
}

fn handle_connection<L>(
    app: &Router,
    header_read_timeout: Duration,
    signal_tx: &watch::Sender<()>,
    close_rx: &watch::Receiver<()>,
    io: L::Io,
    remote_addr: &L::Addr,
) where
    L: axum::serve::Listener,
    L::Io: ConnectedIo<L::Addr>,
{
    let conn_cache = io.connect_info(remote_addr);
    let io = TokioIo::new(io);

    let tower_service = Extension(ConnectInfo(conn_cache))
        .layer(app.clone())
        .map_request(|req: Request<Incoming>| req.map(Body::new));

    let hyper_service = TowerToHyperService::new(tower_service);
    let signal_tx = signal_tx.clone();
    let close_rx = close_rx.clone();

    tokio::spawn(async move {
        // not the auto builder of axum: its protocol detection waits for
        // the first bytes of the client without a timeout
        let mut builder = hyper::server::conn::http1::Builder::new();
        // not in axum 0.8.9: without a timer hyper applies no timeout
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(header_read_timeout);

        let mut conn = pin!(builder.serve_connection(io, hyper_service).with_upgrades());
        let mut signal_closed = pin!(signal_tx.closed().fuse());

        loop {
            tokio::select! {
                result = conn.as_mut() => {
                    if let Err(err) = result {
                        debug!("failed to serve connection: {err:#}");
                    }
                    break;
                }
                () = &mut signal_closed => {
                    debug!("signal received in task, starting graceful shutdown");
                    conn.as_mut().graceful_shutdown();
                }
            }
        }

        drop(close_rx);
    });
}

/// The CAs that client certificates are verified against, re-read when the
/// file changes so a `trust` credential that appears or rotates after start
/// takes effect without a restart.
///
/// Holding no CAs is a valid state: it rejects every client, which is what
/// mTLS that is enabled but not yet configured has to do.
struct ClientTrust {
    path: Option<std::path::PathBuf>,
    cache: std::sync::Mutex<TrustCache>,
}

struct TrustCache {
    /// `None` when the file does not (yet) exist.
    mtime: Option<std::time::SystemTime>,
    cas: Vec<tls::Certificate>,
}

/// Read the CA certificates in `path`. Errors carry no path context, callers
/// name the file themselves.
///
/// An `Ok` empty vector means the file parsed but held no certificate.
fn read_client_cas(path: &std::path::Path) -> anyhow::Result<Vec<tls::Certificate>> {
    let pem = std::fs::read(path)?;
    tls::Certificate::from_pem_bundle(&pem)
}

impl ClientTrust {
    fn new(path: Option<&str>) -> Self {
        let trust = Self {
            path: path.map(std::path::PathBuf::from),
            cache: std::sync::Mutex::new(TrustCache {
                mtime: None,
                cas: Vec::new(),
            }),
        };
        trust.maybe_reload();
        if trust.cache.lock().unwrap().cas.is_empty() {
            // Otherwise the only symptom is a per-connection "certificate
            // verify failed", which reads as a bad client certificate.
            match &trust.path {
                Some(p) => warn!(
                    "mTLS is enabled but {} holds no CA, every client is rejected until one appears",
                    p.display()
                ),
                None => warn!(
                    "mTLS is enabled but no CA is configured, so every client will be rejected. \
                     Pass --trust= or supply a 'trust' credential."
                ),
            }
        }
        trust
    }

    /// Re-read the CA file when its mtime changed. Removing the file drops the CAs.
    /// An unparsable or empty file keeps the previous CAs and leaves the mtime untouched
    /// so the next connection retries.
    fn maybe_reload(&self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let mut cache = self.cache.lock().unwrap();
        let on_disk = match path.metadata().and_then(|m| m.modified()) {
            Ok(mtime) => Some(mtime),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                warn!(
                    "cannot stat {}: {e}, keeping cached client CAs",
                    path.display()
                );
                return;
            }
        };
        if on_disk == cache.mtime {
            return;
        }

        let Some(mtime) = on_disk else {
            warn!(
                "{} is gone, mTLS will reject every client until it returns",
                path.display()
            );
            *cache = TrustCache {
                mtime: None,
                cas: Vec::new(),
            };
            return;
        };

        match read_client_cas(path) {
            Ok(cas) if !cas.is_empty() => {
                info!("loaded {} client CA(s) from {}", cas.len(), path.display());
                *cache = TrustCache {
                    mtime: Some(mtime),
                    cas,
                };
            }
            Ok(_) => warn!(
                "empty or corrupt certificate file {}, keeping cached client CAs \
                 (remove the file to withdraw trust)",
                path.display()
            ),
            Err(e) => warn!(
                "cannot load {}: {e:#}, keeping cached client CAs",
                path.display()
            ),
        }
    }

    /// Returns the CAs to verify the next client certificate against.
    fn cas(&self) -> Vec<tls::Certificate> {
        self.maybe_reload();
        self.cache.lock().unwrap().cas.clone()
    }
}

/// A TLS listener's configuration: the handshake parameters, plus the client
/// CAs when mTLS is enabled.
#[derive(Clone)]
struct TlsConfig {
    acceptor: tls::Acceptor,
    /// `None` when mTLS is off, so no client certificate is requested.
    client_trust: Option<Arc<ClientTrust>>,
    /// How long a client gets to complete its handshake before the
    /// connection is dropped.
    handshake_timeout: Duration,
}

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn load_tls_config(
    certs: &[tls::ServerCert],
    client_ca_path: Option<&str>,
    require_client_cert: bool,
) -> anyhow::Result<TlsConfig> {
    Ok(TlsConfig {
        acceptor: tls::Acceptor::new(certs, require_client_cert)?,
        // The CAs are configured per-handshake.
        client_trust: require_client_cert.then(|| Arc::new(ClientTrust::new(client_ca_path))),
        handshake_timeout: TLS_HANDSHAKE_TIMEOUT,
    })
}

/// Certificate credentials, as an `ImportCredential=` glob.
const NAMED_CERT_CREDENTIALS: &str = "varlink-httpd.tls.certificate.*";
/// The keys of [`NAMED_CERT_CREDENTIALS`], paired by name.
const NAMED_KEY_CREDENTIALS: &str = "varlink-httpd.tls.key.*";

/// Returns the ids of the credentials in `creds` that match `glob`, a
/// prefix with a trailing `*`, keyed by the part after the prefix.
fn named_credentials(
    creds: &CredentialsLoader,
    glob: &str,
) -> std::io::Result<std::collections::BTreeMap<String, String>> {
    let prefix = glob.trim_end_matches('*');
    let ids = creds.find_with(&[glob], str::to_string)?;
    Ok(ids
        .into_iter()
        .filter_map(|id| Some((id.strip_prefix(prefix)?.to_string(), id)))
        .collect())
}

/// Returns the server certificates in `creds`, ordered by name.
fn credential_certs(creds: &CredentialsLoader) -> anyhow::Result<Vec<tls::ServerCert>> {
    let mut certs = Vec::new();
    let list = |glob| {
        named_credentials(creds, glob)
            .with_context(|| format!("listing the credentials in {}", creds.dir().display()))
    };
    // systemd skips a credential it cannot decrypt with only a warning, so
    // the missing partner may still be in the credstore
    let not_passed = "was not passed to the service";
    let mut keys = list(NAMED_KEY_CREDENTIALS)?;
    let mut unpaired = std::collections::BTreeMap::new();
    for (name, cert) in list(NAMED_CERT_CREDENTIALS)? {
        if let Some(key) = keys.remove(&name) {
            certs.push(tls::ServerCert {
                cert: creds.expected_path(&cert),
                key: creds.expected_path(&key),
            });
        } else {
            let missing = format!("{}{name}", NAMED_KEY_CREDENTIALS.trim_end_matches('*'));
            unpaired.insert(name, format!("{cert} has no key, {missing} {not_passed}"));
        }
    }
    for (name, key) in keys {
        let missing = format!("{}{name}", NAMED_CERT_CREDENTIALS.trim_end_matches('*'));
        unpaired.insert(
            name,
            format!("{key} has no certificate, {missing} {not_passed}"),
        );
    }
    if !unpaired.is_empty() {
        bail!(
            "unpaired certificate credentials: {} \
             (missing from the credstore, or it could not be decrypted)",
            unpaired.into_values().collect::<Vec<_>>().join("; ")
        );
    }
    Ok(certs)
}

/// Resolve TLS configuration: explicit paths take priority, then systemd's
/// $`CREDENTIALS_DIRECTORY` (see systemd.exec(5)), then self-signed
/// certificates generated and persisted under the state directory.
fn resolve_tls_config(
    cli_certs: &[tls::ServerCert],
    cli_ca: Option<String>,
    creds: Option<&CredentialsLoader>,
    require_mtls: bool,
) -> anyhow::Result<TlsConfig> {
    let cred = |name: &str| -> Option<String> {
        creds
            .and_then(|c| c.path(name))
            .and_then(|p| p.to_str().map(String::from))
    };

    // Fall back to where the credential will appear, not just where one
    // already is: with --require-mtls the CA may only show up on a later
    // `systemctl reload`, and a path we never learned cannot be watched.
    let client_ca = cli_ca
        .or_else(|| cred("trust"))
        .or_else(|| creds.map(|c| c.expected_path("trust").to_string_lossy().into_owned()));

    if !cli_certs.is_empty() {
        return load_tls_config(cli_certs, client_ca.as_deref(), require_mtls);
    }
    let certs = creds.map(credential_certs).transpose()?.unwrap_or_default();
    if !certs.is_empty() {
        // the acceptor names the files, which are named after the credentials
        return load_tls_config(&certs, client_ca.as_deref(), require_mtls)
            .context("loading the certificate credentials");
    }
    // TLS is not optional, generate a self-signed cert.
    let dir = tls_cert::state_dir()?;
    let certs = tls_cert::load_or_generate(&dir)?;
    if require_mtls {
        warn!(
            "The server certificate is self-signed while mTLS is enabled. \
             Clients verifying it against your CA will refuse to connect. \
             Pass --cert=/--key= issued by that CA, or have clients pin the keys above."
        );
    }
    load_tls_config(&certs, client_ca.as_deref(), require_mtls)
}

/// Carries the raw headers so each auth method extracts what it needs
/// without the trait growing a parameter per method.
struct AuthRequest<'a> {
    method: &'a str,
    path: &'a str,
    headers: &'a axum::http::HeaderMap,
    /// From the TLS layer (RFC 9266 exporter), not a header.
    tls_channel_binding: Option<&'a TlsChannelBinding>,
}

impl AuthRequest<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn authorization(&self) -> Option<&str> {
        self.header("authorization")
    }

    /// Token from `Authorization: Bearer <token>`; the scheme is
    /// case-insensitive per RFC 7235.
    fn bearer_token(&self) -> anyhow::Result<&str> {
        let header = self
            .authorization()
            .context("missing Authorization header")?;
        let (scheme, token) = header
            .split_once(' ')
            .context("Authorization header must be 'Bearer <token>'")?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            bail!("Authorization scheme must be 'Bearer'");
        }
        let token = token.trim();
        if token.is_empty() {
            bail!("empty bearer token");
        }
        Ok(token)
    }
}

/// A per-request authentication mechanism selected with `--auth=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthMechanism {
    /// Bearer token signed by an authorized SSH key.
    #[cfg(feature = "sshauth")]
    Ssh,
    /// Bearer API key, checked against a file of SHA-256 hashes.
    ApiKey,
    /// No per-request authentication.
    None,
}

impl AuthMechanism {
    const ALL: &'static [Self] = &[
        #[cfg(feature = "sshauth")]
        Self::Ssh,
        Self::ApiKey,
        Self::None,
    ];

    fn as_str(self) -> &'static str {
        match self {
            #[cfg(feature = "sshauth")]
            Self::Ssh => "ssh",
            Self::ApiKey => "api-key",
            Self::None => "none",
        }
    }

    /// The mechanisms this build accepts, for help and error messages.
    fn names() -> String {
        Self::ALL
            .iter()
            .map(|m| m.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn parse(name: &str) -> anyhow::Result<Self> {
        if let Some(mechanism) = Self::ALL.iter().copied().find(|m| m.as_str() == name) {
            return Ok(mechanism);
        }
        #[cfg(not(feature = "sshauth"))]
        if name == "ssh" {
            bail!("--auth=ssh requires building with the 'sshauth' feature");
        }
        bail!(
            "unknown --auth mechanism '{name}' (valid: {})",
            Self::names()
        );
    }
}

fn parse_auth(value: &str) -> anyhow::Result<Vec<AuthMechanism>> {
    let mut auth = Vec::new();
    for name in value.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let mechanism = AuthMechanism::parse(name)?;
        if !auth.contains(&mechanism) {
            auth.push(mechanism);
        }
    }
    if auth.is_empty() {
        bail!(
            "--auth= needs at least one mechanism ({})",
            AuthMechanism::names()
        );
    }
    if auth.contains(&AuthMechanism::None) && auth.len() > 1 {
        bail!("--auth=none cannot be combined with other mechanisms");
    }
    Ok(auth)
}

trait Authenticator: Send + Sync {
    fn check_request(&self, request: &AuthRequest) -> anyhow::Result<()>;
}

/// Authenticator that accepts every request.
///
/// Pushed explicitly when authentication is delegated to a lower layer
/// (mTLS verified during the TLS handshake) or deliberately disabled
/// (`--insecure`). Making this an explicit authenticator keeps the
/// middleware fail-closed: an empty `authenticators` list always rejects,
/// so no future code path can accidentally turn into open access by
/// failing to push a real authenticator.
struct AllowAllAuthenticator {
    reason: &'static str,
}

impl Authenticator for AllowAllAuthenticator {
    fn check_request(&self, request: &AuthRequest) -> anyhow::Result<()> {
        debug!(
            "auth: allowing {} {} ({})",
            request.method, request.path, self.reason
        );
        Ok(())
    }
}

async fn auth_middleware(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    let tls_channel_binding: Option<TlsChannelBinding> = request
        .extensions()
        .get::<ConnectInfo<VarlinkConnCache>>()
        .and_then(|ci| ci.0.tls_channel_binding.clone());

    let auth_request = AuthRequest {
        method: request.method().as_str(),
        path: request
            .uri()
            .path_and_query()
            .map_or(request.uri().path(), axum::http::uri::PathAndQuery::as_str),
        headers: request.headers(),
        tls_channel_binding: tls_channel_binding.as_ref(),
    };

    debug!(
        "auth: checking {} {} (tls_cb={:?})",
        auth_request.method, auth_request.path, auth_request.tls_channel_binding
    );

    let mut errors = Vec::new();
    // flag instead of early return: `auth_request` borrows `request`, and
    // next.run() needs `request` back by value
    let mut accepted = false;
    for authenticator in state.authenticators.iter() {
        match authenticator.check_request(&auth_request) {
            Ok(()) => {
                debug!(
                    "auth: accepted {} {}",
                    auth_request.method, auth_request.path
                );
                accepted = true;
                break;
            }
            Err(e) => errors.push(format!("{e:#}")),
        }
    }
    if accepted {
        return next.run(request).await;
    }

    let joined = if errors.is_empty() {
        "no authenticators configured".to_string()
    } else {
        errors.join("; ")
    };
    debug!(
        "auth: rejected {} {}: {joined}",
        auth_request.method, auth_request.path
    );
    // the errors would tell a caller which mechanisms are enabled and why
    // each one turned it down
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(json!({"error": "authentication failed"})),
    )
        .into_response()
}

#[derive(Clone)]
struct AppState {
    varlink_sockets: Arc<VarlinkSockets>,
    authenticators: Arc<Vec<Box<dyn Authenticator>>>,
}

/// The IDL of one interface, as fetched from a varlink socket.
///
/// A parsed [`zlink::idl::Interface`] borrows from the IDL text, so fetching
/// and parsing cannot collapse into a single call. Holding the unparsed text
/// in its own type keeps the two halves and their error mapping together.
struct InterfaceIdl(zlink::varlink_service::InterfaceDescription<'static>);

impl InterfaceIdl {
    /// Fetch the IDL of `interface` from `address`.
    ///
    /// The connection guard is dropped before returning: the IDL is owned, so
    /// parsing it needs no connection and must not keep other callers of the
    /// same socket waiting.
    async fn fetch(
        address: &ServiceAddress,
        interface: &str,
        state: &AppState,
        conn_cache: &VarlinkConnCache,
    ) -> Result<Self, AppError> {
        let interface = zlink::names::InterfaceName::try_from(interface)
            .map_err(|e| AppError::bad_request(format!("invalid interface name: {e}")))?;
        let conn_arc = get_varlink_connection(address, state, conn_cache).await?;
        let mut connection = conn_arc.lock().await;

        let description = connection
            .get_interface_description(interface)
            .await?
            .map_err(|e| AppError::bad_gateway(format!("service error: {e}")))?;
        Ok(Self(description))
    }

    fn parse(&self) -> Result<zlink::idl::Interface<'_>, AppError> {
        self.0
            .parse()
            .map_err(|e| AppError::bad_gateway(format!("upstream IDL parse error: {e}")))
    }

    fn raw(&self) -> Result<&str, AppError> {
        self.0
            .as_raw()
            .ok_or_else(|| AppError::bad_gateway("upstream description carries no IDL"))
    }
}

async fn route_openapi_get(
    ConnectInfo(conn_cache): ConnectInfo<VarlinkConnCache>,
    Path((service, interface)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
    State(state): State<AppState>,
) -> Result<axum::Json<Value>, AppError> {
    debug!("GET openapi for service: {service}, interface: {interface}");
    let address = ServiceAddress::parse(&service, &params)?;
    let idl = InterfaceIdl::fetch(&address, &interface, &state, &conn_cache).await?;
    let iface = idl.parse()?;

    // the title and every generated path come from the returned description,
    // so a service that ignores the requested name would hand out a document
    // for a different API with nothing to indicate it
    if iface.name() != interface.as_str() {
        return Err(AppError::bad_gateway(format!(
            "upstream described interface '{}' but '{interface}' was requested",
            iface.name()
        )));
    }

    Ok(axum::Json(openapi::idl_to_openapi(&address, &iface)))
}

/// TODO: consider defining an IDL content type
const IDL_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// The interface description verbatim, as the service returned it.
async fn route_idl_get(
    ConnectInfo(conn_cache): ConnectInfo<VarlinkConnCache>,
    Path((service, interface)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, AppError> {
    debug!("GET idl for service: {service}, interface: {interface}");
    let address = ServiceAddress::parse(&service, &params)?;
    let idl = InterfaceIdl::fetch(&address, &interface, &state, &conn_cache).await?;
    Ok(([("Content-Type", IDL_CONTENT_TYPE)], idl.raw()?.to_string()))
}

async fn route_services_get(State(state): State<AppState>) -> Result<axum::Json<Value>, AppError> {
    debug!("GET services");
    let services = state.varlink_sockets.list_sockets().await?;
    Ok(axum::Json(json!({"services": services})))
}

async fn route_service_get(
    ConnectInfo(conn_cache): ConnectInfo<VarlinkConnCache>,
    Path(service): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    State(state): State<AppState>,
) -> Result<axum::Json<Value>, AppError> {
    debug!("GET service: {service}");
    let address = ServiceAddress::parse(&service, &params)?;
    let conn_arc = get_varlink_connection(&address, &state, &conn_cache).await?;
    let mut connection = conn_arc.lock().await;

    let info = connection
        .get_info()
        .await?
        .map_err(|e| AppError::bad_gateway(format!("service error: {e}")))?;
    Ok(axum::Json(serde_json::to_value(info)?))
}

/// `description` is omitted rather than null so that an undocumented name can
/// be told apart from one documented as nothing.
fn described(name: &str, description: Option<String>) -> Value {
    match description {
        Some(description) => json!({"name": name, "description": description}),
        None => json!({"name": name}),
    }
}

async fn route_service_interface_get(
    ConnectInfo(conn_cache): ConnectInfo<VarlinkConnCache>,
    Path((service, interface)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
    State(state): State<AppState>,
) -> Result<axum::Json<Value>, AppError> {
    debug!("GET service: {service}, interface: {interface}");
    let address = ServiceAddress::parse(&service, &params)?;
    let idl = InterfaceIdl::fetch(&address, &interface, &state, &conn_cache).await?;
    let iface = idl.parse()?;

    let methods: Vec<Value> = iface
        .methods()
        .map(|m| described(m.name(), openapi::method_description(m)))
        .collect();
    let types: Vec<Value> = iface
        .custom_types()
        .map(|t| {
            let comments = match t {
                zlink::idl::CustomType::Object(o) => openapi::comments_to_string(o.comments()),
                zlink::idl::CustomType::Enum(e) => openapi::comments_to_string(e.comments()),
            };
            described(t.name(), comments)
        })
        .collect();
    let errors: Vec<Value> = iface
        .errors()
        .map(|e| described(e.name(), openapi::comments_to_string(e.comments())))
        .collect();
    Ok(axum::Json(json!({
        "methods": methods,
        "types": types,
        "errors": errors,
        // point to the full idl/openapi specs with the details, this view here
        // is really just to get a quick overview
        "idl": format!("/idl/{service}/{interface}{}", address.query()),
        "openapi": format!("/openapi/{service}/{interface}{}", address.query()),
    })))
}

/// Stream varlink `more` replies as a JSON text sequence (RFC 7464).
///
/// Each record is RS (0x1E) + JSON + LF.  The content-type is
/// `application/json-seq`.
fn varlink_call_to_jsonseq(
    mut conn: tokio::sync::OwnedMutexGuard<zlink::tokio::unix::Connection>,
) -> Response {
    let stream = stream! {
        loop {
            match conn.receive_reply::<Value, DynReplyError>().await {
                Ok((reply, _fds)) => {
                    let continues = reply.as_ref().is_ok_and(|r| r.continues().unwrap_or(false));
                    let json_str = match reply {
                        Ok(r) => serde_json::to_string(&r.into_parameters()).unwrap_or_default(),
                        Err(e) => json!({"error": e.error, "parameters": e.parameters}).to_string(),
                    };
                    yield Ok::<_, std::convert::Infallible>(
                        format!("\x1e{json_str}\n"),
                    );
                    if !continues {
                        break;
                    }
                }
                Err(e) => {
                    let error_json = json!({"error": e.to_string()});
                    yield Ok(format!("\x1e{error_json}\n"));
                    break;
                }
            }
        }
    };
    Response::builder()
        .header("Content-Type", "application/json-seq")
        .body(Body::from_stream(stream))
        .unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallMode {
    /// Regular call, one reply, returned as a JSON body.
    Call,
    /// `more` set, replies streamed as a JSON text sequence (RFC 7464).
    More,
    /// `oneway` set, no reply, answered with `204 No Content`.
    Oneway,
}

impl CallMode {
    /// `more` and `oneway` change what the call does, so they are call
    /// parameters and not content negotiation: the `Accept` header is
    /// deliberately not consulted.
    fn from_params(params: &HashMap<String, String>) -> Result<Self, AppError> {
        let flag = |name: &str| match params.get(name).map(String::as_str) {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(other) => Err(AppError::bad_request(format!(
                "invalid value '{other}' for ?{name}=, expected true or false"
            ))),
        };
        match (flag("oneway")?, flag("more")?) {
            (true, true) => Err(AppError::bad_request(
                "?oneway=true cannot be combined with ?more=true",
            )),
            (true, false) => Ok(Self::Oneway),
            (false, true) => Ok(Self::More),
            (false, false) => Ok(Self::Call),
        }
    }
}

/// Call a varlink method on the given service in the requested [`CallMode`].
async fn call_varlink_method(
    address: &ServiceAddress,
    method: &str,
    state: &AppState,
    conn_cache: &VarlinkConnCache,
    mode: CallMode,
    call_args: &HashMap<String, Value>,
) -> Result<Response, AppError> {
    let method_call = DynMethod {
        method,
        parameters: Some(call_args),
    };

    let conn_arc = get_varlink_connection(address, state, conn_cache).await?;
    let mut connection = conn_arc.lock_owned().await;
    match mode {
        CallMode::Oneway => {
            connection
                .send_call(&zlink::Call::new(&method_call).set_oneway(true), vec![])
                .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        CallMode::More => {
            connection
                .send_call(&zlink::Call::new(&method_call).set_more(true), vec![])
                .await?;
            Ok(varlink_call_to_jsonseq(connection))
        }
        CallMode::Call => connection
            .call_method::<_, DynReply, DynReplyError>(&method_call.into(), vec![])
            .await?
            .0
            .map(|r| r.into_parameters().unwrap_or_default().into_response())
            .map_err(AppError::from),
    }
}

/// The request body is the call's parameter object; the spec asks bridges
/// to accept an empty body as `{}`.
fn parse_call_args(body: &[u8]) -> Result<HashMap<String, Value>, AppError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(HashMap::new());
    }
    serde_json::from_slice(body)
        .map_err(|e| AppError::bad_request(format!("invalid JSON request body: {e}")))
}

/// Call a varlink method, deriving the service from the method's
/// interface prefix unless overridden via `?service=`.
async fn route_call_post(
    ConnectInfo(conn_cache): ConnectInfo<VarlinkConnCache>,
    Path(method): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Response, AppError> {
    debug!("POST call for method: {method}, params: {params:#?}");
    let call_args = parse_call_args(&body)?;
    let mode = CallMode::from_params(&params)?;

    let service = if let Some(service) = service_override(&params) {
        service.clone()
    } else {
        method
            .rsplit_once('.')
            .map(|x| x.0)
            .ok_or_else(|| {
                AppError::bad_request(format!(
                    "cannot derive service from method '{method}': no dots in name"
                ))
            })?
            .to_string()
    };
    let address = ServiceAddress::parse(&service, &params)?;

    call_varlink_method(&address, &method, &state, &conn_cache, mode, &call_args).await
}

/// Returns the service that the query names with `?service=` or with
/// `?socket=`, the pre-spec name of this parameter that old clients use.
fn service_override(params: &HashMap<String, String>) -> Option<&String> {
    params.get("service").or_else(|| params.get("socket"))
}

/// Call a varlink method with the service given explicitly in the path.
/// This is the form the generated `OpenAPI` documents use.
async fn route_call_service_post(
    ConnectInfo(conn_cache): ConnectInfo<VarlinkConnCache>,
    Path((service, method)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Response, AppError> {
    debug!("POST call for service: {service}, method: {method}");
    let call_args = parse_call_args(&body)?;
    let mode = CallMode::from_params(&params)?;

    // the override is for the other /call route and has no meaning here;
    // accepting it would suggest it does something
    if service_override(&params).is_some() {
        return Err(AppError::bad_request(
            "?service= is not supported here, the service is already given in the path",
        ));
    }
    let address = ServiceAddress::parse(&service, &params)?;

    call_varlink_method(&address, &method, &state, &conn_cache, mode, &call_args).await
}

/// The largest request the bridge accepts from a client, an HTTP body
/// or a WebSocket message.
const MAX_CLIENT_REQUEST: usize = 4 * 1024 * 1024;

async fn route_ws(
    Path(service): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    State(state): State<AppState>,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    let address = ServiceAddress::parse(&service, &params)?;
    let unix_path = state.varlink_sockets.resolve_socket(&address)?;

    // Connect eagerly so connection failures return proper HTTP errors.
    let varlink_stream = match UnixStream::connect(&unix_path).await {
        Ok(stream) => stream,
        Err(e) => {
            let error = AppError::bad_gateway(format!("cannot connect to {unix_path}: {e}"));
            return Err(state
                .varlink_sockets
                .connect_error(&address, &unix_path, error)
                .await);
        }
    };

    // tungstenite's 64MiB default lets a client make us buffer that much
    let ws = ws
        .max_message_size(MAX_CLIENT_REQUEST)
        .max_frame_size(MAX_CLIENT_REQUEST);
    Ok(ws.on_upgrade(move |ws_socket| handle_ws(ws_socket, varlink_stream)))
}

/// Send each frame as one WS binary message.
async fn send_ws_frames(
    ws: &mut WebSocket,
    frames: impl IntoIterator<Item = Vec<u8>>,
) -> Result<(), axum::Error> {
    for frame in frames {
        ws.send(Message::Binary(frame.into())).await?;
    }
    Ok(())
}

// Time to wait for the close handshake to finish before giving up.
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Finish the close handshake. Bounded so that a stuck peer cannot
/// hold this task forever.
async fn close_ws(ws: &mut WebSocket) {
    let closing_handshake = async {
        // tungstenite only queues the reply to a received close frame,
        // it gets written on the next flush; close() does that flush and
        // sends our own close frame when we are closing first
        if let Err(e) = futures_util::SinkExt::close(ws).await {
            debug!("ws close failed: {e}");
            return;
        }
        // ends when the peers close frame arrived or the connection died
        while let Some(Ok(msg)) = ws.recv().await {
            debug!("ws recv while closing: {msg:?}");
        }
    };
    if tokio::time::timeout(WS_CLOSE_TIMEOUT, closing_handshake)
        .await
        .is_err()
    {
        debug!("timed out closing WebSocket");
    }
}

// Forwards bytes between the websocket and the varlink unix socket in
// both directions; framing decisions live in [`VarlinkFramer`].
async fn handle_ws(mut ws: WebSocket, unix: UnixStream) {
    let (mut unix_read, mut unix_write) = tokio::io::split(unix);
    let mut varlink_framer = VarlinkFramer::new();
    let mut buf: Vec<u8> = Vec::with_capacity(8192);

    loop {
        tokio::select! {
            ws_msg = ws.recv() => {
                let Some(Ok(msg)) = ws_msg else {
                    debug!("ws.recv() returned None or error, client disconnected");
                    break;
                };
                let data = match msg {
                    // The client's half-close, see WsByteStream: the
                    // service gets its EOF and we go on sending what it
                    // still has.
                    Message::Binary(bin) if bin.is_empty() => {
                        debug!("ws recv end of input");
                        if let Err(e) = unix_write.shutdown().await {
                            warn!("varlink shutdown error: {e}");
                        }
                        continue;
                    }
                    Message::Binary(bin) => {
                        debug!("ws recv binary: {} bytes", bin.len());
                        bin
                    }
                    Message::Text(text) => {
                        debug!("ws recv text: {} bytes", text.len());
                        axum::body::Bytes::from(text)
                    }
                    Message::Close(frame) => {
                        debug!("ws recv close frame: {frame:?}");
                        close_ws(&mut ws).await;
                        break;
                    }
                    msg @ (Message::Ping(_) | Message::Pong(_)) => {
                        // keepalives; axum answers pings automatically
                        debug!("ws recv keepalive: {msg:?}");
                        continue;
                    }
                };
                varlink_framer.detect_protocol_upgrade_request(&data);
                if let Err(e) = unix_write.write_all(&data).await {
                    warn!("varlink write error: {e}");
                    close_ws(&mut ws).await;
                    break;
                }
            }
            res = unix_read.read_buf(&mut buf) => {  // this is cancel-safe
                match res {
                    Err(e) => {
                        warn!("varlink read error: {e}");
                        close_ws(&mut ws).await;
                        break;
                    }
                    Ok(0) => {
                        debug!("varlink socket closed (read returned 0)");
                        if let Err(e) = send_ws_frames(&mut ws, varlink_framer.finish()).await {
                            warn!("ws send error: {e}");
                        }
                        close_ws(&mut ws).await;
                        break;
                    }
                    Ok(_) => {
                        let ws_frames = varlink_framer.push_varlink_bytes(&buf);
                        buf.clear();  // clear() keeps the capacity of buf
                        if let Err(e) = send_ws_frames(&mut ws, ws_frames).await {
                            warn!("ws send error: {e}");
                            break;
                        }
                    }
                }
            }
        }
    }
    debug!("handle_ws loop exited");
}

fn create_router(
    varlink_sockets: VarlinkSockets,
    authenticators: Vec<Box<dyn Authenticator>>,
) -> Router {
    let shared_state = AppState {
        varlink_sockets: Arc::new(varlink_sockets),
        authenticators: Arc::new(authenticators),
    };

    // API routes behind auth middleware
    let api = Router::new()
        .route("/services", get(route_services_get))
        .route("/services/{service}", get(route_service_get))
        .route(
            "/services/{service}/{interface}",
            get(route_service_interface_get),
        )
        .route("/idl/{service}/{interface}", get(route_idl_get))
        // not part of the UAPI spec, a bridge-specific extension
        .route("/openapi/{service}/{interface}", get(route_openapi_get))
        .route("/call/{method}", post(route_call_post))
        .route("/call/{service}/{method}", post(route_call_service_post))
        .route("/ws/services/{service}", get(route_ws))
        // pre-spec path, kept so existing varlinkctl-http and websocat URLs work
        .route("/ws/sockets/{service}", get(route_ws))
        .layer(axum::middleware::from_fn_with_state(
            shared_state.clone(),
            auth_middleware,
        ))
        .with_state(shared_state.clone());

    // Health endpoint is always open (no auth)
    Router::new()
        .route("/health", get(|| async { StatusCode::OK }))
        .merge(api)
        .layer(DefaultBodyLimit::max(MAX_CLIENT_REQUEST))
}

async fn shutdown_signal() {
    let ctrl_c = signal::ctrl_c();
    let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())
        .expect("failed to install SIGTERM handler");
    tokio::select! {
        _ = ctrl_c => {},
        _ = sigterm.recv() => {},
    }
    println!("Shutdown signal received, stopping server...");
}

enum Transport {
    Tcp(TcpListener),
    Vsock(VsockListener),
    Relay(tunnel_listener::TunnelListener),
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Transport::Tcp(l) => {
                let addr = l.local_addr().map_err(|_| std::fmt::Error)?;
                write!(f, "{addr}")
            }
            Transport::Vsock(l) => {
                let addr = l.local_addr().map_err(|_| std::fmt::Error)?;
                write!(f, "vsock:{}:{}", addr.cid(), addr.port())
            }
            Transport::Relay(l) => {
                let tunnel = axum::serve::Listener::local_addr(l).map_err(|_| std::fmt::Error)?;
                write!(f, "relay {tunnel}")
            }
        }
    }
}

/// Create a [`Transport`] from a socket-activated file descriptor.
fn listener_from_activated_fd(
    fd: OwnedFd,
    tls_config: Option<TlsConfig>,
) -> anyhow::Result<(Transport, Option<TlsConfig>)> {
    let addr = rustix::net::getsockname(fd.as_fd())?;
    match addr.address_family() {
        rustix::net::AddressFamily::VSOCK => {
            let listener = VsockListener::from(fd);
            Ok((Transport::Vsock(listener), tls_config))
        }
        rustix::net::AddressFamily::INET | rustix::net::AddressFamily::INET6 => {
            let std_listener = std::net::TcpListener::from(fd);
            // needed or tokio panics, see https://github.com/mitsuhiko/listenfd/pull/23
            std_listener.set_nonblocking(true)?;
            Ok((
                Transport::Tcp(TcpListener::from_std(std_listener)?),
                tls_config,
            ))
        }
        family => bail!("unsupported socket family from socket activation: {family:?}"),
    }
}

/// Create a [`Transport`] from an explicit `--bind` address.
async fn listener_from_bind_addr(bind: BindAddr) -> anyhow::Result<Transport> {
    match bind {
        BindAddr::Vsock { cid, port } => {
            let listener = VsockListener::bind(tokio_vsock::VsockAddr::new(cid, port))
                .with_context(|| format!("vsock bind to CID {cid}, port {port}"))?;
            Ok(Transport::Vsock(listener))
        }
        BindAddr::Tcp(ref addr) => {
            let listener = varlink_http_bridge::mptcp::bind(addr)
                .await
                .with_context(|| format!("TCP bind to {addr}"))?;
            Ok(Transport::Tcp(listener))
        }
    }
}

async fn serve_listener(
    listener: Transport,
    tls_config: Option<TlsConfig>,
    app: Router,
    header_read_timeout: Duration,
) -> anyhow::Result<()> {
    let timeout = header_read_timeout;
    match (listener, tls_config) {
        (Transport::Vsock(l), Some(tls)) => {
            serve(AsyncTlsListener::new(l, tls)?, app, timeout).await;
        }
        (Transport::Vsock(l), None) => serve(l, app, timeout).await,
        (Transport::Tcp(l), Some(tls)) => {
            let plain = PlainListener { inner: l };
            serve(AsyncTlsListener::new(plain, tls)?, app, timeout).await;
        }
        (Transport::Tcp(l), None) => serve(PlainListener { inner: l }, app, timeout).await,
        (Transport::Relay(l), Some(tls)) => {
            serve(AsyncTlsListener::new(l, tls)?, app, timeout).await;
        }
        (Transport::Relay(_), None) => {
            unreachable!("--relay is refused together with --insecure");
        }
    }

    Ok(())
}

#[cfg(test)]
async fn start_server(
    listener: Transport,
    tls_config: Option<TlsConfig>,
    varlink_sockets: VarlinkSockets,
    authenticators: Vec<Box<dyn Authenticator>>,
    header_read_timeout: Duration,
) -> anyhow::Result<()> {
    let app = create_router(varlink_sockets, authenticators);
    serve_listener(listener, tls_config, app, header_read_timeout).await
}

// one value per process, the size does not matter
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum Command {
    Bridge(BridgeCli),
    #[cfg(feature = "sshauth")]
    ImportSsh(import_ssh::ImportSsh),
    GenApiKey(auth_api_key::GenApiKey),
}

use varlink_http_bridge::DEFAULT_PORT;

#[derive(Debug)]
enum BindAddr {
    Tcp(String),
    Vsock { cid: u32, port: u32 },
}

/// Parse a bind address string.
///
/// Strings starting with `vsock:` are parsed as vsock addresses, in the
/// syntax of systemd's `ListenStream=`:
/// - `vsock::PORT`    -> `CID_ANY` and the port
/// - `vsock:CID:PORT` -> the CID and the port
///
/// Everything else is treated as a TCP address.
impl std::str::FromStr for BindAddr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let Some(rest) = s.strip_prefix("vsock:") else {
            return Ok(BindAddr::Tcp(s.to_string()));
        };
        let (cid, port) = rest
            .split_once(':')
            .with_context(|| format!("expected vsock:CID:PORT or vsock::PORT, got {s}"))?;
        let cid = if cid.is_empty() {
            vsock::VMADDR_CID_ANY
        } else {
            cid.parse()
                .with_context(|| format!("invalid vsock CID: {cid}"))?
        };
        let port = port
            .parse()
            .with_context(|| format!("invalid vsock port: {port}"))?;
        Ok(BindAddr::Vsock { cid, port })
    }
}

#[derive(Debug)]
struct BridgeCli {
    binds: Vec<BindAddr>,
    varlink_sockets_path: String,
    /// The pairs from `--cert=`/`--key=`, empty if none were given.
    certs: Vec<tls::ServerCert>,
    trust: Option<String>,
    require_mtls: bool,
    authorized_keys: Option<std::path::PathBuf>,
    auth: Vec<AuthMechanism>,
    api_keys: Option<std::path::PathBuf>,
    insecure: bool,
    relay: Option<Url>,
    instance: Option<String>,
}

fn print_help() {
    eprint!(
        "{}",
        indoc::formatdoc! {"
        Usage: varlink-httpd [bridge] [OPTIONS] [VARLINK_SOCKETS_PATH]
               varlink-httpd import-ssh SOURCE [OUTPUT]
               varlink-httpd gen-api-key [--name=NAME] [OUTPUT]

        A HTTP/WebSocket daemon for varlink sockets.

        Subcommands:
          bridge (default)                  start the HTTP/WebSocket server
          import-ssh SOURCE [OUTPUT]        download SSH authorized keys from a URL
          gen-api-key [OUTPUT]              generate an API key and store its hash

        Bridge options:
          VARLINK_SOCKETS_PATH              directory of sockets or a single socket
                                            (default: /run/varlink/registry)
          --bind=ADDR                       address to bind to (repeatable;
                                            default: 0.0.0.0:{DEFAULT_PORT}, or
                                            127.0.0.1:{DEFAULT_PORT} with --insecure)
                                            use vsock::PORT for vsock (e.g. vsock::{DEFAULT_PORT})
                                            use none to serve only via --relay
                                            or socket activation
          --auth=MECHANISMS                 comma-separated per-request authentication
                                            ({auth}); required unless --insecure.
                                            mTLS is enabled separately and applies
                                            on top of whatever is selected here.
                                            none needs mTLS or a single socket
                                            as VARLINK_SOCKETS_PATH (absolute
                                            path, no symlinks)
          --cert=PATH                       TLS certificate PEM file
                                            (default: self-signed, generated
                                            and persisted on first start);
                                            repeat to serve one certificate per
                                            key type, e.g. ML-DSA-87 next to
                                            ECDSA, clients get the one they
                                            can verify
          --key=PATH                        TLS private key PEM file, one per
                                            --cert=: the n-th --key= belongs
                                            to the n-th --cert=
          --trust=PATH                      CA certificate PEM for client verification
                                            (mTLS); implies --require-mtls
          --require-mtls                    require a verified client certificate. The CA
                                            may be supplied later via a 'trust' credential.
                                            Until then every client is rejected
          --authorized-keys=PATH            authorized SSH public keys file
          --api-keys=PATH                   API key hashes file (see gen-api-key)
          --insecure                        run over plain HTTP without any
                                            authentication (DANGEROUS); listens
                                            on localhost only unless --bind= says
                                            otherwise
          --relay=URL                       additionally serve through a
                                            varlink-relayd tunnel; ws://HOST[:PORT]
                                            or wss://HOST[:PORT]; TLS only, refused
                                            together with --insecure (experimental)
          --instance=LABEL                  register the tunnel under a
                                            per-instance node id (with --relay)
          --help                            display this help and exit
    ",
            auth = AuthMechanism::names(),
        }
    );
}

#[cfg(feature = "sshauth")]
fn print_import_ssh_help() {
    eprint!(indoc::indoc! {"
        Usage: varlink-httpd import-ssh SOURCE [OUTPUT]

        Download SSH authorized keys from a URL and save to a local file.

        Positional arguments:
          SOURCE  key source: `gh:<user>` or `https://` URL
          OUTPUT  output file path (default: auto-detected)

        Options:
          --help  display this help and exit
    "});
}

/// A key file flag without its mechanism is a misconfiguration, not a hint:
/// the file would silently never be read.
fn check_mechanism_flags(
    auth: &[AuthMechanism],
    authorized_keys: bool,
    api_keys: bool,
) -> anyhow::Result<()> {
    if api_keys && !auth.contains(&AuthMechanism::ApiKey) {
        bail!("--api-keys= is only used with --auth=api-key");
    }
    #[cfg(feature = "sshauth")]
    if authorized_keys && !auth.contains(&AuthMechanism::Ssh) {
        bail!("--authorized-keys= is only used with --auth=ssh");
    }
    #[cfg(not(feature = "sshauth"))]
    if authorized_keys {
        bail!("--authorized-keys= requires building with the 'sshauth' feature");
    }
    Ok(())
}

fn default_bind(insecure: bool) -> (String, Option<String>) {
    if insecure {
        (
            format!("127.0.0.1:{DEFAULT_PORT}"),
            Some(format!(
                "--insecure listens on 127.0.0.1:{DEFAULT_PORT} only, \
                 pass --bind= if needed"
            )),
        )
    } else {
        (format!("0.0.0.0:{DEFAULT_PORT}"), None)
    }
}

#[allow(clippy::too_many_lines)]
fn parse_cli(mut parser: lexopt::Parser) -> anyhow::Result<Command> {
    use lexopt::prelude::*;

    let mut bind_strs: Vec<String> = Vec::new();
    let mut varlink_sockets_path = String::from("/run/varlink/registry");
    let mut certs = Vec::new();
    let mut keys = Vec::new();
    let mut trust = None;
    let mut require_mtls = false;
    let mut authorized_keys = None;
    let mut auth = None;
    let mut api_keys = None;
    let mut insecure = false;
    let mut relay = None;
    let mut instance = None;
    let mut got_positional = false;

    while let Some(arg) = parser.next()? {
        match arg {
            Long("bind") => bind_strs.push(parser.value()?.parse()?),
            Long("cert") => certs.push(parser.value()?.parse()?),
            Long("key") => keys.push(parser.value()?.parse()?),
            Long("trust") => trust = Some(parser.value()?.parse()?),
            Long("require-mtls") => require_mtls = true,
            Long("authorized-keys") => authorized_keys = Some(parser.value()?.into()),
            Long("auth") => auth = Some(parse_auth(&parser.value()?.string()?)?),
            Long("api-keys") => api_keys = Some(parser.value()?.into()),
            Long("insecure") => insecure = true,
            Long("relay") => {
                // not parser.value()?.parse(): its error repeats the value,
                // which may hold a password
                let url = parser.value()?.string()?;
                relay = Some(url.parse().context("parsing --relay")?);
            }
            Long("instance") => instance = Some(parser.value()?.parse()?),
            Long("help") => {
                print_help();
                std::process::exit(0);
            }
            #[cfg(feature = "sshauth")]
            Value(val) if !got_positional && val == "import-ssh" => {
                return parse_import_ssh_args(&mut parser);
            }
            Value(val) if !got_positional && val == "gen-api-key" => {
                return parse_gen_api_key_args(&mut parser);
            }
            Value(val) if !got_positional && val == "bridge" => {
                // explicit "bridge" subcommand, just consume the keyword
                got_positional = false;
            }
            Value(val) if !got_positional => {
                varlink_sockets_path = val.parse()?;
                got_positional = true;
            }
            _ => return Err(arg.unexpected().into()),
        }
    }

    let bind_none = bind_strs.iter().any(|s| s == "none");
    if bind_none && bind_strs.len() > 1 {
        bail!("--bind=none cannot be combined with other --bind addresses");
    }
    if bind_none {
        bind_strs.clear();
    } else if bind_strs.is_empty() {
        let (bind, note) = default_bind(insecure);
        if let Some(note) = note {
            warn!("{note}");
        }
        bind_strs.push(bind);
    }
    let binds: Vec<BindAddr> = bind_strs
        .iter()
        .map(|s| s.parse())
        .collect::<Result<_, _>>()?;

    let require_mtls = require_mtls || trust.is_some();

    // Under --insecure the TLS options are never read. Silently dropping
    // --trust would turn a setup that asked for mTLS into an open one.
    if insecure {
        for (name, set) in [
            ("--cert=", !certs.is_empty()),
            ("--key=", !keys.is_empty()),
            ("--trust=", trust.is_some()),
            ("--require-mtls", require_mtls),
        ] {
            if set {
                bail!("--insecure serves plain HTTP and can't be combined with {name}");
            }
        }
        // plaintext through the relay is readable and forgeable by
        // anyone who knows the node id, and node ids are not secret
        if relay.is_some() {
            bail!("--insecure serves plain HTTP and can't be combined with --relay=");
        }
    }
    if instance.is_some() && relay.is_none() {
        bail!("--instance only makes sense together with --relay");
    }

    if let Some(path) = trust.as_deref() {
        let cas = read_client_cas(std::path::Path::new(path))
            .with_context(|| format!("--trust={path}"))?;
        if cas.is_empty() {
            bail!("--trust={path} holds no certificate");
        }
    }

    let auth = match auth {
        Some(auth) if insecure && auth != [AuthMechanism::None] => bail!(
            "--insecure runs without authentication and can't be combined with --auth={}",
            auth.iter()
                .map(|m| m.as_str())
                .collect::<Vec<_>>()
                .join(","),
        ),
        Some(auth) => auth,
        // --insecure already states that no authentication is wanted.
        None if insecure => vec![AuthMechanism::None],
        None => bail!(
            "--auth= is required, pick the mechanisms to enable ({})",
            AuthMechanism::names()
        ),
    };

    check_mechanism_flags(&auth, authorized_keys.is_some(), api_keys.is_some())?;

    let certs = varlink_http_bridge::cert_flags::pair(certs, keys)?;

    Ok(Command::Bridge(BridgeCli {
        binds,
        varlink_sockets_path,
        certs,
        trust,
        require_mtls,
        authorized_keys,
        auth,
        api_keys,
        insecure,
        relay,
        instance,
    }))
}

fn print_gen_api_key_help() {
    eprint!(indoc::indoc! {"
        Usage: varlink-httpd gen-api-key [--name=NAME] [OUTPUT]

        Generate a random API key and append its SHA-256 hash to an
        API keys file. The key itself is printed to stdout exactly once
        and stored nowhere.

        Positional arguments:
          OUTPUT       API keys file path (default: auto-detected)

        Options:
          --name=NAME  name for the key in the file (default: derived from hash)
          --help       display this help and exit
    "});
}

fn parse_gen_api_key_args(parser: &mut lexopt::Parser) -> anyhow::Result<Command> {
    use lexopt::prelude::*;

    let mut name = None;
    let mut output = None;

    while let Some(arg) = parser.next()? {
        match arg {
            Long("name") => name = Some(parser.value()?.parse()?),
            Long("help") => {
                print_gen_api_key_help();
                std::process::exit(0);
            }
            Value(val) if output.is_none() => output = Some(val.into()),
            _ => return Err(arg.unexpected().into()),
        }
    }

    Ok(Command::GenApiKey(auth_api_key::GenApiKey { name, output }))
}

#[cfg(feature = "sshauth")]
fn parse_import_ssh_args(parser: &mut lexopt::Parser) -> anyhow::Result<Command> {
    use lexopt::prelude::*;

    let mut source = None;
    let mut output = None;

    while let Some(arg) = parser.next()? {
        match arg {
            Long("help") => {
                print_import_ssh_help();
                std::process::exit(0);
            }
            Value(val) if source.is_none() => source = Some(val.parse()?),
            Value(val) if output.is_none() => output = Some(val.parse()?),
            _ => return Err(arg.unexpected().into()),
        }
    }

    let source =
        source.ok_or_else(|| anyhow::anyhow!("import-ssh: SOURCE argument is required"))?;
    Ok(Command::ImportSsh(import_ssh::ImportSsh { source, output }))
}

/// Warns about credentials present in `creds` that are unused due to flag
/// usage, or `None` when every credential present is read.
///
/// Credentials don't enable mechanisms implicitly, and concrete flag values
/// take precedence over credentials. The warning names the unused credentials
/// and why they aren't used so we can point at potential misconfiguration.
fn unread_credentials_warning(creds: &CredentialsLoader, cli: &BridgeCli) -> Option<String> {
    let mut unread: Vec<String> = Vec::new();
    // diagnostics only, so an unreadable directory lists nothing
    let named_ids = |glob| {
        named_credentials(creds, glob)
            .unwrap_or_default()
            .into_values()
    };
    let insecure = "--insecure serves plain HTTP";

    // certificates on the command line replace all certificate credentials
    let mut tls_credentials: Vec<_> = named_ids(NAMED_CERT_CREDENTIALS)
        .chain(named_ids(NAMED_KEY_CREDENTIALS))
        .map(|id| (id, !cli.insecure, insecure, !cli.certs.is_empty()))
        .collect();
    tls_credentials.push((
        "trust".to_string(),
        cli.require_mtls,
        if cli.insecure {
            insecure
        } else {
            "pass --require-mtls to enable mTLS"
        },
        cli.trust.is_some(),
    ));

    for (name, read, why, explicit) in tls_credentials {
        if creds.path(&name).is_none() {
            continue;
        }
        let why = if !read {
            Some(why)
        } else if explicit {
            Some("an explicit path takes priority")
        } else {
            None
        };
        if let Some(why) = why {
            unread.push(format!("{name} ({why})"));
        }
    }

    unread.extend(auth_api_key::unread_credentials(
        creds,
        cli.auth.contains(&AuthMechanism::ApiKey),
        cli.api_keys.is_some(),
    ));

    #[cfg(feature = "sshauth")]
    unread.extend(auth_ssh::unread_credentials(
        creds,
        cli.auth.contains(&AuthMechanism::Ssh),
        cli.authorized_keys.is_some(),
    ));

    if unread.is_empty() {
        return None;
    }
    Some(format!(
        "credential(s) present but unused by this configuration: {}",
        unread.join("; ")
    ))
}

/// What makes serving without per-request authentication acceptable.
#[derive(Clone, Debug)]
enum AuthNoneAllowedBecause {
    Insecure,
    /// the client is authenticated by mTLS instead
    Mtls,
    /// only this one socket is served, by its real path (no symlinks).
    /// Whoever can write to its directory decides what is reachable
    /// without auth, so that directory must be trusted (e.g. root-owned)
    Socket(std::path::PathBuf),
}

impl AuthNoneAllowedBecause {
    /// `sockets` must be the ones served, so that the check below and the
    /// service share one open directory
    fn new(cli: &BridgeCli, sockets: &VarlinkSockets) -> Option<Self> {
        if cli.insecure {
            Some(Self::Insecure)
        } else if cli.require_mtls {
            Some(Self::Mtls)
        } else {
            let VarlinkSockets::SingleSocket { dirfd, name } = sockets else {
                return None;
            };
            let path = std::path::Path::new(&cli.varlink_sockets_path);
            let dir = format!("/proc/self/fd/{}", dirfd.as_raw_fd());
            // the kernel reports the real path of the open directory, so a
            // symlink in any component (which could later point elsewhere)
            // makes it differ from the path given
            let is_plain_socket = std::fs::read_link(&dir)
                .is_ok_and(|real| Some(real.as_path()) == path.parent())
                && std::fs::symlink_metadata(format!("{dir}/{name}"))
                    .is_ok_and(|m| m.file_type().is_socket());
            is_plain_socket.then(|| Self::Socket(path.to_path_buf()))
        }
    }
}

/// The middleware accepts a request as soon as one of these accepts it, so an
/// empty list rejects everything.
///
/// `etc_root` is the filesystem root for the well-known `/etc/varlink-httpd`
/// key discovery; only tests override it.
#[cfg_attr(not(feature = "sshauth"), allow(unused_variables))]
fn build_authenticators(
    auth: &[AuthMechanism],
    auth_none_allowed_because: Option<&AuthNoneAllowedBecause>,
    authorized_keys: Option<&std::path::Path>,
    api_keys: Option<&std::path::Path>,
    creds: Option<&CredentialsLoader>,
    etc_root: &std::path::Path,
) -> anyhow::Result<Vec<Box<dyn Authenticator>>> {
    let mut authenticators: Vec<Box<dyn Authenticator>> = Vec::new();
    for mechanism in auth {
        match mechanism {
            #[cfg(feature = "sshauth")]
            AuthMechanism::Ssh => authenticators.push(Box::new(create_ssh_authenticator(
                authorized_keys.map(std::path::Path::to_path_buf),
                creds.cloned(),
                etc_root,
            )?)),
            AuthMechanism::ApiKey => authenticators.push(Box::new(
                auth_api_key::create_api_key_authenticator(
                    api_keys.map(std::path::Path::to_path_buf),
                    creds.cloned(),
                    etc_root,
                )?
                .context(
                    "--auth=api-key needs an API keys file: pass --api-keys= or create \
                     /etc/varlink-httpd/api-keys (see gen-api-key)",
                )?,
            )),
            AuthMechanism::None => {
                let reason = match auth_none_allowed_because {
                    Some(AuthNoneAllowedBecause::Insecure) => {
                        warn!("running without authentication");
                        "--insecure"
                    }
                    Some(AuthNoneAllowedBecause::Mtls) => {
                        "--auth=none, client verified at TLS layer"
                    }
                    Some(AuthNoneAllowedBecause::Socket(socket)) => {
                        warn!("running without authentication for {}", socket.display());
                        "--auth=none for a single socket"
                    }
                    None => bail!(
                        "--auth=none needs mTLS (--require-mtls) to authenticate clients, \
                         a single socket (absolute path, no directory, no symlinks) as \
                         VARLINK_SOCKETS_PATH, or --insecure"
                    ),
                };
                authenticators.push(Box::new(AllowAllAuthenticator { reason }));
            }
        }
    }

    Ok(authenticators)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // not using "tracing" crate here because its quite big (>1.2mb to the production build)
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    let command = parse_cli(lexopt::Parser::from_env())?;

    let cli = match command {
        #[cfg(feature = "sshauth")]
        Command::ImportSsh(cmd) => return import_ssh::run(cmd),
        Command::GenApiKey(cmd) => return auth_api_key::run_gen_api_key(cmd),
        Command::Bridge(cli) => cli,
    };

    let creds = CredentialsLoader::from_env();

    if let Some(creds) = &creds
        && let Some(warning) = unread_credentials_warning(creds, &cli)
    {
        warn!("{warning}");
    }

    let varlink_sockets = VarlinkSockets::from_path(&cli.varlink_sockets_path)?;
    let authenticators = build_authenticators(
        &cli.auth,
        AuthNoneAllowedBecause::new(&cli, &varlink_sockets).as_ref(),
        cli.authorized_keys.as_deref(),
        cli.api_keys.as_deref(),
        creds.as_ref(),
        std::path::Path::new("/"),
    )?;

    let tls_config = if cli.insecure {
        None
    } else {
        Some(resolve_tls_config(
            &cli.certs,
            cli.trust,
            creds.as_ref(),
            cli.require_mtls,
        )?)
    };
    let scheme = if tls_config.is_some() {
        "HTTPS"
    } else {
        "HTTP"
    };

    let app = create_router(varlink_sockets, authenticators);

    // Socket activation: consume all activated fds, or fall back to explicit --bind
    // run with e.g. "systemd-socket-activate -l 127.0.0.1:1031 -- varlink-httpd"
    let mut listeners: Vec<(Transport, Option<TlsConfig>)> = Vec::new();
    let mut listenfd = ListenFd::from_env();
    for idx in 0..listenfd.len() {
        if let Some(raw_fd) = listenfd.take_raw_fd(idx)? {
            // SAFETY: listenfd.take_raw_fd() returns a valid, owned fd from socket activation
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            listeners.push(listener_from_activated_fd(fd, tls_config.clone())?);
        }
    }

    if listeners.is_empty() {
        // No socket activation: bind explicitly based on --bind (or
        // default); --bind=none leaves the list empty on purpose
        if cli.binds.is_empty() && cli.relay.is_none() {
            bail!("--bind=none without --relay= or socket activation leaves nothing to serve");
        }
        for bind in cli.binds {
            let listener = listener_from_bind_addr(bind).await?;
            listeners.push((listener, tls_config.clone()));
        }
    } else {
        eprintln!("Varlink proxy started (socket-activated)");
    }

    // the tunnel is one more listener, TLS and auth included
    if let Some(url) = &cli.relay {
        warn!("--relay is EXPERIMENTAL and subject to change without advance notice");
        let node_id = varlink_http_bridge::node_id::local_node_id(cli.instance.as_deref())?;
        let listener = tunnel_listener::TunnelListener::start(url, node_id)?;
        listeners.push((Transport::Relay(listener), tls_config.clone()));
    }

    let mut join_set = tokio::task::JoinSet::new();
    for (listener, tls) in listeners {
        eprintln!(
            "Forwarding {scheme} {listener} -> Varlink: {}",
            cli.varlink_sockets_path
        );
        let app_clone = app.clone();
        join_set.spawn(async move {
            serve_listener(listener, tls, app_clone, HEADER_READ_TIMEOUT).await
        });
    }

    // Wait for all listeners; propagate the first error
    while let Some(result) = join_set.join_next().await {
        result??;
    }

    Ok(())
}
#[cfg(test)]
mod tests;
