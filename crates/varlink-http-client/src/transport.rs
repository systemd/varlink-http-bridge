// SPDX-License-Identifier: LGPL-2.1-or-later

//! Dialing a varlink-httpd: TCP or vsock, TLS with the client's trust
//! configuration, then the WebSocket upgrade that an auth method (see
//! `client_auth`) adds its headers to.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use log::{debug, warn};
use tokio_tungstenite::tungstenite;

use varlink_http_core::tls::{self, Certificate, ClientCert};
use varlink_http_core::url::Url;
use varlink_http_core::{AsyncStream, BoxedStream, TlsChannelBinding};

use crate::WebSocket;
use crate::config::{config_dirs, find_client_cert, find_config_file};
use crate::error::NotReached;

/// What `known-hosts` records about a peer, one per line:
///
/// ```text
/// myserver:1031   sha256//SHPiyqubI9L9Nor4n+SKT5CodBou6KDBMeyJlTib/38=
/// otherhost:1031  ca
/// ```
#[derive(Debug, PartialEq, Eq)]
enum KnownHost {
    /// Pinned public key of a self-signed server. Trust on first use, pin to
    /// ensure we are talking to the same system on second contact.
    /// Written as the `sha256//…` the daemon prints on startup, so an operator
    /// can paste an entry in ahead of time.
    Pin(String),
    /// A trust authority vouched for this peer. No key is pinned, so the
    /// server stays free to rotate its key. Recorded so we don't fall back
    /// to trust a self-sigend cert for the server in a later contact.
    TrustAuthority,
}

impl KnownHost {
    /// Parse a recorded value; `None` if the line carries none.
    fn parse(value: &str) -> Option<Self> {
        if value == "ca" {
            return Some(Self::TrustAuthority);
        }
        let pin = value.strip_prefix("sha256//").unwrap_or(value);
        (!pin.is_empty()).then(|| Self::Pin(pin.to_string()))
    }
}

/// The value as written to `known-hosts`; the inverse of [`KnownHost::parse`].
impl std::fmt::Display for KnownHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pin(pin) => write!(f, "sha256//{pin}"),
            Self::TrustAuthority => f.write_str("ca"),
        }
    }
}

/// Find the entry for `peer` in the open `known-hosts` file `f`, which the
/// caller must have locked. `path` only names that file in errors.
fn find_known_host(f: &mut std::fs::File, path: &Path, peer: &str) -> Result<Option<KnownHost>> {
    use std::io::Read as _;

    let mut text = String::new();
    f.read_to_string(&mut text)
        .with_context(|| format!("reading {}", path.display()))?;
    for line in text.lines() {
        let line = line
            .split_once('#')
            .map_or(line, |(before, _)| before)
            .trim();
        let Some((host, value)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        if host == peer {
            let known = KnownHost::parse(value.trim())
                .with_context(|| format!("{}: empty value recorded for {peer}", path.display()))?;
            return Ok(Some(known));
        }
    }
    Ok(None)
}

/// Look up what the `known-hosts` file at `path` records for `peer`.
/// `None` if there is no entry or no file yet.
fn lookup_known_host(path: &Path, peer: &str) -> Result<Option<KnownHost>> {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    // A concurrent record_known_host() could otherwise show us half a line,
    // which would parse as a wrong pin.
    f.lock_shared()
        .with_context(|| format!("locking {}", path.display()))?;
    find_known_host(&mut f, path, peer)
}

/// Returns what the first of `paths` that knows `peer` records about it.
fn lookup_known_hosts(paths: &[PathBuf], peer: &str) -> Result<Option<KnownHost>> {
    for path in paths {
        if let Some(recorded) = lookup_known_host(path, peer)? {
            return Ok(Some(recorded));
        }
    }
    Ok(None)
}

/// Record what `peer` proved on first contact in the `known-hosts` file.
/// Fails if an entry for `peer` exists that contradicts `host`.
fn record_known_host(path: &Path, peer: &str, host: &KnownHost) -> Result<()> {
    use std::io::Write as _;

    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    // This can run concurrently so we need the flock
    f.lock()
        .with_context(|| format!("locking {}", path.display()))?;
    if let Some(recorded) = find_known_host(&mut f, path, peer)? {
        if recorded != *host {
            anyhow::bail!(
                "another client recorded {recorded} in {} meanwhile, but this \
                 connection saw {host}. One of the two did not reach the real server.",
                path.display()
            );
        }
        debug!("{peer}: another client recorded {recorded} meanwhile, keeping that.");
        return Ok(());
    }
    let line = format!("{peer}\t{host}\n");
    f.write_all(line.as_bytes())
        .with_context(|| format!("writing {}", path.display()))?;

    match host {
        KnownHost::Pin(_) => warn!(
            "{peer}: no key recorded, trusting the one presented on first contact. \
             Recorded {host} in {}.",
            path.display()
        ),
        KnownHost::TrustAuthority => debug!(
            "{peer}: recorded as vouched for by a trust authority in {}.",
            path.display()
        ),
    }
    Ok(())
}

/// What `known-hosts` has to say about the peer, if a file is in use at all.
#[derive(Debug)]
enum Tofu {
    /// No file: only [`ServerTrust`] decides.
    Off,
    /// Nothing recorded for the peer yet.
    FirstContact,
    /// What the peer presented last time; it must present the same again.
    Recorded(KnownHost),
}

/// Whether the server key is `pin`, with or without the `sha256//` prefix;
/// `mismatch` is the refusal otherwise.
fn pin_matches(cert: &Certificate, pin: &str, mismatch: &'static str) -> Result<(), &'static str> {
    let actual = cert
        .public_key_pin()
        .map_err(|_| "cannot fingerprint the server key")?;
    if pin.strip_prefix("sha256//").unwrap_or(pin) == actual {
        Ok(())
    } else {
        Err(mismatch)
    }
}

/// Decide whether the server's certificate is acceptable.
///
/// A pinned key decides alone. Otherwise PKI is the real signal, so a
/// validated certificate is always accepted, and `known-hosts` only governs
/// the certificates nothing vouches for. Accepting early is also what lets a
/// [`KnownHost::TrustAuthority`] peer rotate its key: the new certificate
/// validates and never reaches the rules below.
///
/// The refusal reason is a message, not an error, because [`tls::Verify`]
/// can only answer yes or no and stores it for the caller.
fn verify_server_cert(
    cert: &Certificate,
    chain_ok: bool,
    trust: &ServerTrust,
    tofu: &Tofu,
) -> Result<(), &'static str> {
    match trust {
        // Before chain_ok: a certificate some CA vouches for is still not
        // the pinned server unless it carries the pinned key.
        ServerTrust::Pin(pin) => {
            return pin_matches(cert, pin, "the server key does not match the pinned one");
        }
        // A stale known-hosts pin is left alone; it still catches a later
        // downgrade.
        _ if chain_ok => return Ok(()),
        ServerTrust::Ca(_) => {
            return Err("certificate does not validate against the configured server-ca-file");
        }
        ServerTrust::SystemCas => {}
    }
    if !cert.is_self_signed() {
        return Err("certificate does not validate against trust authority");
    }

    match tofu {
        Tofu::Off => {
            Err("certificate is self-signed and no known-hosts file is in use to trust it")
        }
        Tofu::FirstContact => Ok(()),
        Tofu::Recorded(KnownHost::TrustAuthority) => Err(
            "this peer was reached before with a certificate signed by a trust authority \
             and now presents a self-signed one. Refusing the downgrade. If the server \
             really stopped using a CA cert, delete its known-hosts line.",
        ),
        Tofu::Recorded(KnownHost::Pin(pin)) => pin_matches(
            cert,
            pin,
            "the server key does not match the one recorded in known-hosts. \
             Either the server was reinstalled, or this is not the same server.",
        ),
    }
}

/// Who may vouch for the server's certificate. With a CA file or a pinned
/// key nothing else is accepted; with the system store a self-signed
/// certificate can still be trusted through `known-hosts`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerTrust {
    /// The system CA store vouches for the server.
    #[default]
    SystemCas,
    /// Only this CA (a PEM file) vouches for the server.
    Ca(PathBuf),
    /// The key of a server with a self-signed certificate, `sha256//…` as
    /// varlink-httpd prints it at startup for the certificate it generates.
    /// Not for a certificate a private CA issued; use [`ServerTrust::Ca`]
    /// for that.
    Pin(String),
}

/// How a bridge is reached: TCP or vsock, and for TLS how the server is
/// trusted and who the client is.
#[derive(Debug, Clone, Default)]
pub(crate) struct Transport {
    /// Who may vouch for the server.
    pub(crate) server_trust: ServerTrust,
    /// The `known-hosts` files for trust on first use of self-signed servers:
    /// a peer is looked up in each in turn and a new one is recorded in the
    /// first. Empty turns that off.
    pub(crate) known_hosts: Vec<PathBuf>,
    /// Presented when set; servers that require mTLS refuse without it.
    pub(crate) client_cert: Option<ClientCert>,
}

impl Transport {
    /// Returns the settings from `varlinkctl-http`'s config dirs: `server-ca-file`,
    /// `client-cert-file` with `client-key-file`, and `known-hosts`, each
    /// used if present.
    ///
    /// # Errors
    /// Returns an error if the client certificate or its key is missing,
    /// or if it cannot tell whether a file is there.
    pub(crate) fn from_env() -> Result<Self> {
        let dirs = config_dirs();
        let server_trust = find_config_file(&dirs, "server-ca-file")?
            .map_or(ServerTrust::SystemCas, ServerTrust::Ca);
        Ok(Self {
            server_trust,
            known_hosts: dirs.iter().map(|d| d.join("known-hosts")).collect(),
            client_cert: find_client_cert(&dirs)?,
        })
    }

    /// Returns a TLS connector for this transport. If the server certificate is
    /// refused, the reason lands in `refusal` for the error message.
    fn tls_connector(
        &self,
        tofu: Tofu,
        refusal: Arc<OnceLock<&'static str>>,
    ) -> Result<tls::Connector> {
        let roots = match &self.server_trust {
            ServerTrust::Ca(ca) => tls::Roots::Exclusive(ca.clone()),
            ServerTrust::SystemCas | ServerTrust::Pin(_) => tls::Roots::System,
        };
        let trust = self.server_trust.clone();
        let verify: tls::Verify = Arc::new(move |cert, chain_ok| {
            match verify_server_cert(cert, chain_ok, &trust, &tofu) {
                Ok(()) => true,
                Err(why) => {
                    // The callback can only answer yes or no, so the reason
                    // has to be kept here.
                    let _ = refusal.set(why);
                    false
                }
            }
        });
        tls::Connector::new(&roots, self.client_cert.as_ref(), Some(verify))
    }

    /// TLS-handshake `stream`, returning it with the RFC 9266 channel binding.
    ///
    /// `peer` identifies the server in `known-hosts` and must be stable and
    /// unique per endpoint (`host:port`, or `vsock:CID:PORT`).
    ///
    /// `verify_hostname=false` is for vsock where there is no hostname; the
    /// peer certificate is still verified against the CA chain.
    async fn handshake<S: AsyncStream + 'static>(
        &self,
        peer: &str,
        domain: &str,
        verify_hostname: bool,
        stream: S,
        error_context: &'static str,
    ) -> Result<(BoxedStream, Option<TlsChannelBinding>)> {
        let tofu = if self.known_hosts.is_empty() {
            Tofu::Off
        } else {
            match lookup_known_hosts(&self.known_hosts, peer)? {
                None => Tofu::FirstContact,
                Some(recorded) => Tofu::Recorded(recorded),
            }
        };
        let first_contact = matches!(tofu, Tofu::FirstContact);

        let refusal = Arc::new(OnceLock::new());
        let connector = self.tls_connector(tofu, Arc::clone(&refusal))?;
        // The hostname check stays on so CA-issued certificates are still
        // name-checked; self-signed ones fail here too, which
        // verify_server_cert tolerates.
        let (tls_stream, validated) = connector
            .connect(domain, verify_hostname, stream)
            .await
            .map_err(|e| {
                e.context(match refusal.get() {
                    Some(why) => format!("{peer}: {why}"),
                    None => error_context.to_string(),
                })
            })?;

        if first_contact
            && let Some(known_hosts) = self.known_hosts.first()
            && let Some(cert) = tls::peer_certificate(&tls_stream)
        {
            let observed = if validated {
                KnownHost::TrustAuthority
            } else {
                KnownHost::Pin(cert.public_key_pin()?)
            };
            record_known_host(known_hosts, peer, &observed)
                .with_context(|| format!("recording what {peer} presented"))?;
        }

        let tls_channel_binding = tls::channel_binding(&tls_stream);
        Ok((Box::new(tls_stream), Some(tls_channel_binding)))
    }

    async fn connect_vsock(
        &self,
        url: &Url,
        cid: u32,
        port: u32,
    ) -> Result<(BoxedStream, String, Option<TlsChannelBinding>)> {
        let use_tls = url.is_tls();
        let path_and_query = url.path_and_query().map_or("/", |pq| pq.as_str());
        let ws_url = format!("{}://vsock{path_and_query}", url.ws_scheme());
        debug!("connecting to vsock CID {cid}:{port} (tls: {use_tls})");
        let raw_stream = tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(cid, port))
            .await
            .with_context(|| NotReached(format!("vsock connect to CID {cid}:{port} failed")))?;

        if use_tls {
            let (stream, tls_channel_binding) = self
                .handshake(
                    &format!("vsock:{cid}:{port}"),
                    "vsock",
                    false,
                    raw_stream,
                    "TLS handshake over vsock failed: check client cert if server requires mTLS",
                )
                .await?;
            Ok((stream, ws_url, tls_channel_binding))
        } else {
            Ok((Box::new(raw_stream), ws_url, None))
        }
    }

    async fn connect_tcp(
        &self,
        url: &Url,
    ) -> Result<(BoxedStream, String, Option<TlsChannelBinding>)> {
        let ws_url = format!(
            "{}://{}{}",
            url.ws_scheme(),
            url.authority().map_or("", |a| a.as_str()),
            url.path_and_query().map_or("/", |pq| pq.as_str())
        );
        let use_tls = url.is_tls();
        let host = url.hostname();
        let port = url.port_u16().unwrap_or(if use_tls { 443 } else { 80 });

        debug!("connecting to {host}:{port} (tls: {use_tls})");
        let tcp = varlink_http_core::mptcp::connect((host, port))
            .await
            .with_context(|| NotReached(format!("TCP connect to {host}:{port} failed")))?;
        varlink_http_core::set_tcp_keepalive_and_nodelay(&tcp)
            .context("configure client socket")?;

        if use_tls {
            let (stream, tls_channel_binding) = self
                .handshake(
                    &format!("{host}:{port}"),
                    host,
                    true,
                    tcp,
                    "TLS handshake failed: check client certificate if server requires mTLS",
                )
                .await?;
            Ok((stream, ws_url, tls_channel_binding))
        } else {
            Ok((Box::new(tcp), ws_url, None))
        }
    }

    /// The TLS channel binding is returned so auth headers can be signed
    /// over it before the WebSocket upgrade.
    pub(crate) async fn connect(
        &self,
        url: &Url,
    ) -> Result<(
        BoxedStream,
        tungstenite::http::Request<()>,
        Option<TlsChannelBinding>,
    )> {
        use tungstenite::client::IntoClientRequest;

        let (stream, ws_url, tls_channel_binding) = if let Some((cid, port)) = url.vsock_addr() {
            self.connect_vsock(url, cid, port).await?
        } else {
            self.connect_tcp(url).await?
        };

        // Use into_client_request() here as it auto-generates standard WS upgrade headers,
        // then we add our auth headers too
        let request = ws_url
            .into_client_request()
            .context("building WS request")?;
        Ok((stream, request, tls_channel_binding))
    }
}

fn resp_body_text(resp: &tungstenite::http::Response<Option<Vec<u8>>>) -> Option<String> {
    resp.body()
        .as_deref()
        .filter(|b| !b.is_empty())
        .map(|b| String::from_utf8_lossy(b).into_owned())
}

pub(crate) async fn ws_upgrade(
    request: tungstenite::http::Request<()>,
    stream: BoxedStream,
    is_tls: bool,
) -> Result<WebSocket> {
    // anyhow keeps the tungstenite::Error downcastable through context():
    // the SSH-retry logic detects a 401 via downcast_ref.
    let (ws, _) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|e| {
            let http_detail = match &e {
                tungstenite::Error::Http(resp) => match resp_body_text(resp) {
                    Some(body) => format!(": HTTP {}: {body}", resp.status()),
                    None => format!(": HTTP {}", resp.status()),
                },
                _ => String::new(),
            };
            let tls_hint = if is_tls {
                " (check client cert if server requires mTLS)"
            } else {
                ""
            };
            anyhow::Error::new(e)
                .context(format!("WebSocket handshake failed{http_detail}{tls_hint}"))
        })?;
    debug!("WebSocket established");
    Ok(ws)
}

#[cfg(test)]
mod pin_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn known_hosts_lookup_is_per_peer_and_tolerates_formatting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known-hosts");
        assert_eq!(lookup_known_host(&path, "a:1031").unwrap(), None);

        std::fs::write(
            &path,
            "# a comment\n\
             a:1031\tsha256//AAAA=\n\
             b:1031   BBBB=\n\
             \n\
             c:1031 sha256//CCCC= # trailing comment\n\
             d:1031\tca\n",
        )
        .unwrap();

        let pin = |s: &str| KnownHost::Pin(s.to_string());
        // the daemon's own output pastes in verbatim, prefix and all
        assert_eq!(
            lookup_known_host(&path, "a:1031").unwrap(),
            Some(pin("AAAA="))
        );
        // ...and a bare value works too
        assert_eq!(
            lookup_known_host(&path, "b:1031").unwrap(),
            Some(pin("BBBB="))
        );
        assert_eq!(
            lookup_known_host(&path, "c:1031").unwrap(),
            Some(pin("CCCC="))
        );
        // the marker for a peer a trust authority vouched for
        assert_eq!(
            lookup_known_host(&path, "d:1031").unwrap(),
            Some(KnownHost::TrustAuthority)
        );
        // a different port is a different peer
        assert_eq!(lookup_known_host(&path, "a:1032").unwrap(), None);
    }

    #[test]
    fn a_peer_is_looked_up_in_each_file_and_recorded_in_the_first() {
        let tmp = tempfile::tempdir().unwrap();
        let user = tmp.path().join("user/known-hosts");
        let system = tmp.path().join("system/known-hosts");
        std::fs::create_dir(tmp.path().join("system")).unwrap();
        std::fs::write(&system, "a:1031\tsha256//SYSTEM=\nb:1031\tca\n").unwrap();
        let paths = [user, system.clone()];
        let pin = |s: &str| KnownHost::Pin(s.to_string());

        assert_eq!(
            lookup_known_hosts(&paths, "a:1031").unwrap(),
            Some(pin("SYSTEM="))
        );
        assert_eq!(lookup_known_hosts(&paths, "c:1031").unwrap(), None);

        record_known_host(&paths[0], "a:1031", &pin("USER=")).unwrap();
        assert_eq!(
            lookup_known_hosts(&paths, "a:1031").unwrap(),
            Some(pin("USER="))
        );
        assert_eq!(
            lookup_known_hosts(&paths, "b:1031").unwrap(),
            Some(KnownHost::TrustAuthority)
        );
        assert_eq!(
            std::fs::read_to_string(&system).unwrap(),
            "a:1031\tsha256//SYSTEM=\nb:1031\tca\n"
        );
    }

    #[test]
    fn recorded_entries_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("known-hosts");
        let entries = [
            ("host:1031", KnownHost::Pin("AAAA=".to_string())),
            ("other:1031", KnownHost::Pin("BBBB=".to_string())),
            ("ca-backed:1031", KnownHost::TrustAuthority),
        ];
        for (peer, host) in &entries {
            record_known_host(&path, peer, host).unwrap();
        }
        for (peer, host) in &entries {
            assert_eq!(lookup_known_host(&path, peer).unwrap().as_ref(), Some(host));
        }
    }

    #[test]
    fn concurrent_first_contacts_record_a_peer_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known-hosts");
        let pin = "A".repeat(43) + "=";
        // every thread meets every peer, as if 16 clients contacted 8 servers at once
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let path = path.clone();
                let host = KnownHost::Pin(pin.clone());
                std::thread::spawn(move || {
                    for i in 0..8 {
                        record_known_host(&path, &format!("peer{i}:1031"), &host).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<_> = text.lines().collect();
        lines.sort_unstable();
        let expected: Vec<_> = (0..8)
            .map(|i| format!("peer{i}:1031\tsha256//{pin}"))
            .collect();
        assert_eq!(lines, expected);
    }

    #[test]
    fn recording_refuses_what_a_concurrent_client_contradicts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known-hosts");
        let pin = |s: &str| KnownHost::Pin(s.to_string());

        record_known_host(&path, "a:1031", &pin("AAAA=")).unwrap();
        record_known_host(&path, "a:1031", &pin("AAAA=")).unwrap();
        // a different key means one of the two clients was intercepted
        let err = record_known_host(&path, "a:1031", &pin("BBBB=")).unwrap_err();
        assert!(err.to_string().contains("another client recorded"), "{err}");
        record_known_host(&path, "a:1031", &KnownHost::TrustAuthority).unwrap_err();

        record_known_host(&path, "b:1031", &KnownHost::TrustAuthority).unwrap();
        // self-signed after a trust authority vouched is a downgrade
        record_known_host(&path, "b:1031", &pin("AAAA=")).unwrap_err();

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "a:1031\tsha256//AAAA=\nb:1031\tca\n"
        );
    }

    /// A throwaway certificate and what signs as it.
    struct Identity {
        cert: Certificate,
        /// The certificate as PEM.
        pem: String,
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
    }

    /// A throwaway identity. Given an `issuer` the certificate is signed by
    /// it and so is not self-signed; without one it signs itself.
    fn identity(cn: &str, issuer: Option<&Identity>, is_ca: bool) -> Identity {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        if is_ca {
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        }
        let pem = match issuer {
            Some(ca) => params.signed_by(&key, &rcgen::Issuer::from_params(&ca.params, &ca.key)),
            None => params.self_signed(&key),
        }
        .unwrap()
        .pem();
        let cert = Certificate::from_pem_bundle(pem.as_bytes())
            .unwrap()
            .remove(0);
        Identity {
            cert,
            pem,
            params,
            key,
        }
    }

    /// Rejecting inside the verify callback must abort before we send our own
    /// certificate; rejecting after the handshake would already have leaked it.
    #[tokio::test]
    async fn a_refused_server_never_sees_our_client_certificate() {
        for reject in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let write = |name: &str, pem: &str| {
                let path = dir.path().join(name);
                std::fs::write(&path, pem).unwrap();
                path
            };
            let server = identity("srv", None, false);
            let ca = identity("ca", None, true);
            let client = identity("cli", Some(&ca), false);
            let client_cert = ClientCert {
                cert: write("cli.pem", &client.pem),
                key: write("cli.key", &client.key.serialize_pem()),
            };

            let acceptor = tls::Acceptor::new(
                &[tls::ServerCert {
                    cert: write("srv.pem", &server.pem),
                    key: write("srv.key", &server.key.serialize_pem()),
                }],
                true,
            )
            .unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let saw_client_cert = acceptor
                    .accept(Some(&[ca.cert]), stream)
                    .await
                    .map(|tls| tls::peer_certificate(&tls).is_some());
                let _ = tx.send(saw_client_cert);
            });

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let connector = tls::Connector::new(
                &tls::Roots::System,
                Some(&client_cert),
                Some(Arc::new(move |_cert, _chain_ok| !reject)),
            )
            .unwrap();
            match connector.connect("srv", false, stream).await {
                Ok((mut tls, _)) => {
                    use tokio::io::AsyncReadExt;
                    assert!(!reject, "a refused server must fail the handshake");
                    // keeps the connection up until the server is done with it
                    let _ = tls.read(&mut [0u8; 1]).await;
                }
                Err(e) => assert!(reject, "handshake failed: {e:#}"),
            }

            let saw_client_cert = tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap()
                .unwrap();
            if reject {
                let err = saw_client_cert.expect_err("a refused server completed the handshake");
                // only our alert shows that it was us who hung up, and a
                // certificate is never sent after an alert
                assert!(
                    format!("{err:#}").to_lowercase().contains("alert"),
                    "the server failed on its own: {err:#}"
                );
            } else {
                assert!(
                    saw_client_cert.unwrap(),
                    "the server must see our certificate when we accept it"
                );
            }
        }
    }

    fn self_signed_pin() -> (Identity, String) {
        let id = identity("leaf", None, false);
        let pin = id.cert.public_key_pin().unwrap();
        (id, pin)
    }

    #[test]
    fn a_validated_chain_wins_and_known_hosts_is_not_consulted() {
        let (id, _) = self_signed_pin();
        // a deliberately wrong recorded key must not veto the CA
        let wrong = Tofu::Recorded(KnownHost::Pin("AAAA=".to_string()));
        assert!(verify_server_cert(&id.cert, true, &ServerTrust::SystemCas, &wrong).is_ok());
    }

    #[test]
    fn an_unprovable_issuer_is_refused_even_with_a_recorded_key() {
        let ca = identity("ca", None, true);
        let leaf = identity("leaf", Some(&ca), false);
        let pin = Tofu::Recorded(KnownHost::Pin(leaf.cert.public_key_pin().unwrap()));
        let err = verify_server_cert(&leaf.cert, false, &ServerTrust::SystemCas, &pin).unwrap_err();
        assert!(err.contains("does not validate"), "{err}");
    }

    #[test]
    fn self_signed_is_governed_by_known_hosts() {
        let (id, pin) = self_signed_pin();
        let system = ServerTrust::SystemCas;
        // first contact, Transport::handshake records afterwards
        assert!(verify_server_cert(&id.cert, false, &system, &Tofu::FirstContact).is_ok());
        let recorded = Tofu::Recorded(KnownHost::Pin(pin));
        assert!(verify_server_cert(&id.cert, false, &system, &recorded).is_ok());
        let wrong = Tofu::Recorded(KnownHost::Pin("AAAA=".to_string()));
        let err = verify_server_cert(&id.cert, false, &system, &wrong).unwrap_err();
        assert!(err.contains("does not match"), "{err}");
    }

    /// A pin accepts its key and refuses any other, whatever else the
    /// certificate says.
    #[test]
    fn a_pin_decides_by_the_key_alone() {
        let (id, pin) = self_signed_pin();
        // as varlink-httpd prints it, and bare
        let printed = ServerTrust::Pin(format!("sha256//{pin}"));
        assert!(verify_server_cert(&id.cert, false, &printed, &Tofu::Off).is_ok());
        let pinned = ServerTrust::Pin(pin);
        assert!(verify_server_cert(&id.cert, false, &pinned, &Tofu::Off).is_ok());

        let ca = identity("ca", None, true);
        let leaf = identity("leaf", Some(&ca), false);
        let leaf_pin = ServerTrust::Pin(leaf.cert.public_key_pin().unwrap());
        assert!(verify_server_cert(&leaf.cert, false, &leaf_pin, &Tofu::Off).is_ok());

        let err = verify_server_cert(&leaf.cert, false, &pinned, &Tofu::Off).unwrap_err();
        assert!(err.contains("pinned"), "{err}");
    }

    /// A certificate that validates, e.g. one a public CA issued to someone
    /// else, must not get past a pin for another key.
    #[test]
    fn a_pin_refuses_another_key_even_when_the_chain_validates() {
        let (id, pin) = self_signed_pin();
        let (other, _) = self_signed_pin();
        let pinned = ServerTrust::Pin(pin);
        let err = verify_server_cert(&other.cert, true, &pinned, &Tofu::Off).unwrap_err();
        assert!(err.contains("pinned"), "{err}");
        assert!(verify_server_cert(&id.cert, true, &pinned, &Tofu::Off).is_ok());
    }

    /// Without a `known-hosts` file there is no first contact to trust.
    #[test]
    fn without_known_hosts_a_self_signed_server_is_refused() {
        let (id, _) = self_signed_pin();
        let err =
            verify_server_cert(&id.cert, false, &ServerTrust::SystemCas, &Tofu::Off).unwrap_err();
        assert!(err.contains("known-hosts"), "{err}");
    }

    /// The downgrade the `ca` record exists to catch: a peer only ever reached
    /// with a certificate a trust authority vouched for must not be allowed to
    /// turn up self-signed, even though no key was ever pinned for it.
    #[test]
    fn a_ca_backed_peer_refuses_a_later_self_signed_certificate() {
        let (id, _) = self_signed_pin();
        let ca_backed = Tofu::Recorded(KnownHost::TrustAuthority);
        let err =
            verify_server_cert(&id.cert, false, &ServerTrust::SystemCas, &ca_backed).unwrap_err();
        assert!(err.contains("Refusing the downgrade"), "{err}");
    }

    /// ...while pinning no key, so the server stays free to rotate as long as
    /// what it presents still validates.
    #[test]
    fn a_ca_backed_peer_may_rotate_its_key() {
        let ca = identity("ca", None, true);
        for cn in ["leaf", "leaf-after-rotation"] {
            // a fresh keypair each time round, so this is a real rotation
            let leaf = identity(cn, Some(&ca), false);
            let ca_backed = Tofu::Recorded(KnownHost::TrustAuthority);
            assert!(
                verify_server_cert(&leaf.cert, true, &ServerTrust::SystemCas, &ca_backed).is_ok(),
                "{cn} must be accepted"
            );
        }
    }

    #[test]
    fn a_configured_ca_disables_first_contact_trust() {
        let (id, _) = self_signed_pin();
        let ca = ServerTrust::Ca("/etc/varlinkctl-http/server-ca-file".into());
        let err = verify_server_cert(&id.cert, false, &ca, &Tofu::FirstContact).unwrap_err();
        assert!(err.contains("server-ca-file"), "{err}");
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "sshauth")]
    mod sshauth {
        use tokio::io::AsyncWriteExt;

        /// Wraps the handshake error the same way `ws_upgrade` does.
        async fn handshake_error(response: &'static str) -> anyhow::Error {
            // capacity must fit the unread client request or the handshake deadlocks
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            server.write_all(response.as_bytes()).await.unwrap();
            tokio_tungstenite::client_async("ws://localhost/", client)
                .await
                .map(|_| ())
                .map_err(|e| anyhow::Error::new(e).context("WebSocket handshake failed"))
                .expect_err("handshake should fail")
        }

        /// A handshake 401 must stay downcastable to `tungstenite::Error::Http`
        /// through the anyhow context so the sshauth retry logic can detect it.
        #[tokio::test]
        async fn test_ws_handshake_401_is_detected_as_unauthorized() {
            let err =
                handshake_error("HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n").await;
            assert!(crate::sshauth_client::is_http_unauthorized(&err), "{err:#}");
        }

        #[tokio::test]
        async fn test_ws_handshake_other_error_is_not_unauthorized() {
            let err =
                handshake_error("HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n")
                    .await;
            assert!(
                !crate::sshauth_client::is_http_unauthorized(&err),
                "{err:#}"
            );
        }
    }
}
