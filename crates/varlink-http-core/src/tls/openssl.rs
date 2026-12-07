// SPDX-License-Identifier: LGPL-2.1-or-later

//! The OpenSSL backend of [`crate::tls`].

use std::path::Path;
use std::pin::Pin;

use anyhow::{Context, bail};
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    SslAcceptor, SslConnector, SslContextBuilder, SslFiletype, SslMethod, SslVerifyMode, SslVersion,
};
use openssl::x509::X509;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{ClientCert, Roots, ServerCert, Verify};
use crate::{TLS_CHANNEL_BINDING_LABEL, TLS_CHANNEL_BINDING_LEN, TlsChannelBinding};

/// An established TLS session over `S`.
pub type Stream<S> = tokio_openssl::SslStream<S>;

/// An X.509 certificate.
#[derive(Clone)]
pub struct Certificate(X509);

impl Certificate {
    /// Parses every certificate in `pem`. A PEM without any certificate is
    /// an empty vector, not an error.
    ///
    /// # Errors
    /// Returns an error if a certificate in `pem` is malformed.
    pub fn from_pem_bundle(pem: &[u8]) -> anyhow::Result<Vec<Self>> {
        Ok(X509::stack_from_pem(pem)
            .context("parsing PEM certificates")?
            .into_iter()
            .map(Self)
            .collect())
    }

    /// Returns the fingerprint of the public key: base64 of the SHA-256
    /// digest of the DER-encoded `SubjectPublicKeyInfo`, which is what
    /// `curl --pinnedpubkey sha256//…` expects.
    ///
    /// # Errors
    /// Returns an error if the key cannot be extracted or DER-encoded, or
    /// SHA-256 is not available.
    pub fn public_key_pin(&self) -> anyhow::Result<String> {
        let spki = self
            .0
            .public_key()
            .context("reading certificate public key")?
            .public_key_to_der()
            .context("encoding SubjectPublicKeyInfo")?;
        let digest = sha256(&spki).context("hashing SubjectPublicKeyInfo")?;
        Ok(super::base64(&digest))
    }

    /// Returns whether the certificate names itself as its own issuer.
    #[must_use]
    pub fn is_self_signed(&self) -> bool {
        self.0
            .issuer_name()
            .try_cmp(self.0.subject_name())
            .is_ok_and(std::cmp::Ordering::is_eq)
    }

    /// Returns the subject as text, like `CN="host", O="org"`. The values
    /// are quoted and escaped, so the text is safe to log.
    #[must_use]
    pub fn subject(&self) -> String {
        self.0
            .subject_name()
            .entries()
            .filter_map(|e| {
                let obj = e.object().nid().short_name().ok()?;
                let val = e.data().to_string().ok()?;
                // the peer picks the value: unescaped, a newline in it
                // would start a log line of its own
                Some(format!("{obj}={val:?}"))
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Exports the RFC 9266 channel binding of an established TLS 1.3 session.
///
/// # Panics
/// Panics if the export fails or yields only zeros, neither of which
/// happens with TLS 1.3.
#[must_use]
pub fn channel_binding<S>(stream: &Stream<S>) -> TlsChannelBinding {
    let mut buf = [0u8; TLS_CHANNEL_BINDING_LEN];
    stream
        .ssl()
        .export_keying_material(&mut buf, TLS_CHANNEL_BINDING_LABEL, Some(&[]))
        .expect("export_keying_material must succeed with TLS 1.3");
    assert!(
        buf.iter().any(|&b| b != 0),
        "TLS channel binding must not be all zeros"
    );
    TlsChannelBinding(super::base64(&buf))
}

/// Returns the certificate the peer presented, if any.
#[must_use]
pub fn peer_certificate<S>(stream: &Stream<S>) -> Option<Certificate> {
    stream.ssl().peer_certificate().map(Certificate)
}

/// Loads `key` and checks it against the certificate chain file `cert`.
fn load_and_check_key(cert: &str, key: &Path) -> anyhow::Result<PKey<Private>> {
    let pem = std::fs::read(key).with_context(|| format!("reading key {}", key.display()))?;
    let pkey = PKey::private_key_from_pem(&pem)
        .with_context(|| format!("parsing key {}", key.display()))?;
    // in a context of its own: OpenSSL checks a key against the certificate
    // of its key type, which in the acceptor may be an earlier pair's
    let mut probe =
        SslContextBuilder::new(SslMethod::tls_server()).context("creating TLS context")?;
    probe
        .set_certificate_chain_file(cert)
        .with_context(|| format!("loading certificate {cert}"))?;
    probe
        .set_private_key(&pkey)
        .and_then(|()| probe.check_private_key())
        .with_context(|| format!("certificate {cert} and key {} do not match", key.display()))?;
    Ok(pkey)
}

/// The server side of TLS: certificates and their keys, TLS 1.3 only.
#[derive(Clone)]
pub struct Acceptor(SslAcceptor);

impl Acceptor {
    /// Loads the PEM certificate chain and key of each of `certs`. Each
    /// handshake presents the one the client's signature algorithms allow.
    /// With `require_client_cert` a handshake only succeeds for a client
    /// certificate that the CAs passed to [`Acceptor::accept`] vouch for,
    /// and no session can be resumed.
    ///
    /// # Errors
    /// Returns an error if `certs` is empty, a pair cannot be loaded or does
    /// not match, or two certificates have keys of the same type.
    pub fn new(certs: &[ServerCert], require_client_cert: bool) -> anyhow::Result<Self> {
        if certs.is_empty() {
            bail!("no server certificate given");
        }
        let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())
            .context("creating TLS acceptor")?;
        // mozilla_modern_v5 already requires TLS 1.3; set explicitly, as
        // the RFC 9266 channel binding is only guaranteed unique with TLS
        // 1.3 and must not depend on what a future profile allows
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .context("requiring TLS 1.3")?;
        let mut loaded: Vec<(&Path, PKey<Private>)> = Vec::with_capacity(certs.len());
        for pair in certs {
            let cert_path = utf8_path(&pair.cert, "certificate")?;
            let pkey = load_and_check_key(cert_path, &pair.key)?;
            builder
                .set_certificate_chain_file(cert_path)
                .with_context(|| format!("loading certificate {}", pair.cert.display()))?;
            builder
                .set_private_key(&pkey)
                .with_context(|| format!("loading key {}", pair.key.display()))?;
            // OpenSSL keeps one certificate per key type, counting all EC
            // curves as one type, and silently replaces an earlier one.
            // Installing an earlier key again fails if its certificate was
            // replaced, unless it is the very same key.
            // https://docs.openssl.org/3.5/man3/SSL_CTX_use_certificate/
            for (earlier_cert, earlier_pkey) in &loaded {
                if earlier_pkey.public_eq(&pkey) {
                    bail!(
                        "certificates {} and {} have the same key",
                        earlier_cert.display(),
                        pair.cert.display()
                    );
                }
                builder.set_private_key(earlier_pkey).with_context(|| {
                    format!(
                        "certificates {} and {} have keys of the same type, \
                         and only one certificate per key type can be served",
                        earlier_cert.display(),
                        pair.cert.display()
                    )
                })?;
            }
            loaded.push((&pair.cert, pkey));
        }
        if require_client_cert {
            builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
            // OpenSSL fails a resuming client without a session id context,
            // and with one it would not check the client certificate again
            // https://docs.openssl.org/3.5/man3/SSL_CTX_set_num_tickets/
            builder
                .set_num_tickets(0)
                .context("disabling session tickets")?;
        }
        Ok(Self(builder.build()))
    }

    /// Performs the TLS handshake on an accepted `stream`. `client_cas` are
    /// the CAs a client certificate is verified against in this handshake.
    ///
    /// # Errors
    /// Returns an error if the handshake fails.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client_cas: Option<&[Certificate]>,
        stream: S,
    ) -> anyhow::Result<Stream<S>> {
        let mut ssl = openssl::ssl::Ssl::new(self.0.context()).context("SSL context error")?;
        // per handshake so that the CAs can be rotated without a new acceptor
        if let Some(cas) = client_cas {
            // SSL_set0_verify_cert_store takes ownership, so the store
            // cannot be shared; the certificates are refcounted
            let mut store = openssl::x509::store::X509StoreBuilder::new()
                .context("creating client CA store")?;
            for ca in cas {
                store.add_cert(ca.0.clone()).context("adding a client CA")?;
            }
            ssl.set_verify_cert_store(store.build())
                .context("installing client CA store")?;
        }
        let mut tls_stream =
            tokio_openssl::SslStream::new(ssl, stream).context("SSL stream creation failed")?;
        Pin::new(&mut tls_stream)
            .accept()
            .await
            .context("TLS handshake failed")?;
        Ok(tls_stream)
    }
}

/// Returns `path` as a string for rust-openssl's file loaders, which panic on
/// a path that is not UTF-8. `what` names the file in the error.
fn utf8_path<'a>(path: &'a Path, what: &str) -> anyhow::Result<&'a str> {
    path.to_str()
        .with_context(|| format!("{what} path {} is not UTF-8", path.display()))
}

/// Returns a trust store holding only the certificates in `ca_path`.
fn exclusive_ca_store(ca_path: &Path) -> anyhow::Result<openssl::x509::store::X509Store> {
    let pem = std::fs::read(ca_path)
        .with_context(|| format!("reading CA certificate {}", ca_path.display()))?;
    let certs = X509::stack_from_pem(&pem)
        .with_context(|| format!("parsing CA certificate {}", ca_path.display()))?;
    if certs.is_empty() {
        bail!("no PEM certificate found in {}", ca_path.display());
    }

    let mut store =
        openssl::x509::store::X509StoreBuilder::new().context("creating certificate store")?;
    for cert in certs {
        store
            .add_cert(cert)
            .with_context(|| format!("adding a certificate from {}", ca_path.display()))?;
    }
    Ok(store.build())
}

/// The client side of TLS. Building one is expensive, so reuse it.
#[derive(Clone)]
pub struct Connector(SslConnector);

impl Connector {
    /// Returns a TLS 1.3 only connector that verifies servers against the
    /// system CA store, without a client certificate.
    ///
    /// # Errors
    /// Returns an error if the TLS library cannot be set up.
    pub fn system() -> anyhow::Result<Self> {
        Self::new(&Roots::System, None, None)
    }

    /// Returns a TLS 1.3 only connector. `client_cert` is presented to
    /// servers that ask for one. With `verify` the callback has the last
    /// word on the server certificate, otherwise it has to validate against
    /// `roots`.
    ///
    /// # Errors
    /// Returns an error if a file cannot be loaded, or the client
    /// certificate and key do not match.
    pub fn new(
        roots: &Roots,
        client_cert: Option<&ClientCert>,
        verify: Option<Verify>,
    ) -> anyhow::Result<Self> {
        let mut builder =
            SslConnector::builder(SslMethod::tls_client()).context("creating TLS connector")?;
        // the RFC 9266 channel binding is only guaranteed unique with TLS 1.3
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .context("requiring TLS 1.3")?;

        if let Some(ClientCert { cert, key }) = client_cert {
            let cert_path = utf8_path(cert, "client certificate")?;
            let key_path = utf8_path(key, "client key")?;
            builder
                .set_certificate_chain_file(cert_path)
                .with_context(|| format!("loading client certificate {}", cert.display()))?;
            builder
                .set_private_key_file(key_path, SslFiletype::PEM)
                .with_context(|| format!("loading client key {}", key.display()))?;
            builder
                .check_private_key()
                .context("client certificate and key do not match")?;
        }

        if let Roots::Exclusive(ca) = roots {
            // set_ca_file would extend the pre-loaded system store
            builder.set_cert_store(
                exclusive_ca_store(ca)
                    .with_context(|| format!("loading CA certificate {}", ca.display()))?,
            );
        }

        if let Some(verify) = verify {
            builder.set_verify_callback(SslVerifyMode::PEER, move |chain_ok, ctx| {
                // errors above the leaf abort on their own
                if ctx.error_depth() != 0 {
                    return chain_ok;
                }
                ctx.current_cert()
                    .is_some_and(|cert| verify(&Certificate(cert.to_owned()), chain_ok))
            });
        }
        Ok(Self(builder.build()))
    }

    /// Performs the TLS handshake on a connected `stream`. Returns the
    /// session and whether the server certificate validated against the
    /// roots, which can be false only if a [`Verify`] accepted it.
    ///
    /// `verify_hostname=false` is for transports without a hostname; the
    /// certificate chain is still verified.
    ///
    /// # Errors
    /// Returns an error if the handshake fails.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        domain: &str,
        verify_hostname: bool,
        stream: S,
    ) -> anyhow::Result<(Stream<S>, bool)> {
        let mut config = self.0.configure().context("TLS configure")?;
        config.set_verify_hostname(verify_hostname);
        let ssl = config.into_ssl(domain).context("TLS setup")?;
        let mut tls_stream = tokio_openssl::SslStream::new(ssl, stream).context("TLS stream")?;
        Pin::new(&mut tls_stream).connect().await?;
        let validated = tls_stream.ssl().verify_result() == openssl::x509::X509VerifyResult::OK;
        Ok((tls_stream, validated))
    }
}

/// Returns the SHA-256 digest of `data`.
///
/// # Errors
/// Returns an error if the TLS library cannot compute SHA-256.
pub fn sha256(data: &[u8]) -> anyhow::Result<[u8; 32]> {
    // not openssl::sha::sha256, which ignores a failure and returns
    // uninitialized memory
    let digest = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)
        .context("computing SHA-256")?;
    (*digest)
        .try_into()
        .context("SHA-256 digest has an unexpected length")
}

/// Returns the HMAC-SHA256 of `msg` under `key`.
///
/// # Errors
/// Returns an error if the TLS library fails.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> anyhow::Result<[u8; 32]> {
    use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};

    let key = PKey::hmac(key).context("creating HMAC key")?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key).context("creating signer")?;
    signer.update(msg).context("hashing")?;
    let mut mac = [0u8; 32];
    signer.sign(&mut mac).context("computing HMAC")?;
    Ok(mac)
}

/// Fills `buf` with cryptographically secure random bytes.
///
/// # Errors
/// Returns an error if the system has no randomness to give.
pub fn random_bytes(buf: &mut [u8]) -> anyhow::Result<()> {
    openssl::rand::rand_bytes(buf).context("reading random bytes")
}

/// Compares `a` and `b` in time that depends only on their length.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && openssl::memcmp::eq(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::x509::{X509StoreContext, store::X509StoreRef};

    type Identity = (X509, openssl::pkey::PKey<openssl::pkey::Private>);

    /// A throwaway P-256 CA, or a leaf signed by `issuer` when one is given.
    fn identity(cn: &str, issuer: Option<&Identity>) -> Identity {
        identity_with_key(cn, ec_key(openssl::nid::Nid::X9_62_PRIME256V1), issuer)
    }

    /// A fresh EC key on `curve`.
    fn ec_key(curve: openssl::nid::Nid) -> PKey<Private> {
        let group = openssl::ec::EcGroup::from_curve_name(curve).unwrap();
        PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap()
    }

    /// Like [`identity`], with `key` instead of a fresh P-256 key.
    fn identity_with_key(cn: &str, key: PKey<Private>, issuer: Option<&Identity>) -> Identity {
        use openssl::{asn1::Asn1Time, hash::MessageDigest, nid::Nid, pkey::Id, x509};

        let mut nb = x509::X509NameBuilder::new().unwrap();
        nb.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        let name = nb.build();

        let mut b = x509::X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        match issuer {
            Some((cert, _)) => b.set_issuer_name(cert.subject_name()).unwrap(),
            None => b.set_issuer_name(&name).unwrap(),
        }
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        if issuer.is_none() {
            b.append_extension(
                x509::extension::BasicConstraints::new()
                    .critical()
                    .ca()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        }
        let signer = issuer.map_or(&key, |(_, k)| k);
        // EdDSA takes no separate digest
        let digest = match signer.id() {
            Id::ED25519 | Id::ED448 => MessageDigest::null(),
            _ => MessageDigest::sha256(),
        };
        b.sign(signer, digest).unwrap();
        (b.build(), key)
    }

    /// Writes `identity` to `dir` as `<name>.pem` and `<name>.key`.
    fn write_server_cert(dir: &Path, name: &str, identity: &Identity) -> ServerCert {
        let server_cert = ServerCert {
            cert: dir.join(format!("{name}.pem")),
            key: dir.join(format!("{name}.key")),
        };
        std::fs::write(&server_cert.cert, identity.0.to_pem().unwrap()).unwrap();
        std::fs::write(
            &server_cert.key,
            identity.1.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        server_cert
    }

    /// Returns the certificate `acceptor` shows a client that offers only
    /// `sigalgs`, in `SSL_CTX_set1_sigalgs_list` syntax.
    async fn served_certificate(acceptor: &Acceptor, sigalgs: &str) -> X509 {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let acceptor = acceptor.clone();
        let server = tokio::spawn(async move { acceptor.accept(None, theirs).await.map(drop) });

        let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        connector.set_sigalgs_list(sigalgs).unwrap();
        let ssl = connector
            .build()
            .configure()
            .unwrap()
            .verify_hostname(false)
            .into_ssl("srv")
            .unwrap();
        let mut tls = tokio_openssl::SslStream::new(ssl, ours).unwrap();
        Pin::new(&mut tls)
            .connect()
            .await
            .unwrap_or_else(|e| panic!("handshake offering {sigalgs} failed: {e}"));
        let cert = tls
            .ssl()
            .peer_certificate()
            .expect("the server presented no certificate");
        // read until the server hangs up, so it can send its session tickets
        // to an open socket
        let _ = tokio::io::AsyncReadExt::read(&mut tls, &mut [0u8; 1]).await;
        server
            .await
            .unwrap()
            .unwrap_or_else(|e| panic!("server side of the handshake failed: {e:#}"));
        cert
    }

    #[tokio::test]
    async fn serves_the_certificate_the_client_can_verify() {
        let dir = tempfile::tempdir().unwrap();
        let ecdsa = identity("ecdsa", None);
        let ed25519 = identity_with_key("ed25519", PKey::generate_ed25519().unwrap(), None);
        let acceptor = Acceptor::new(
            &[
                write_server_cert(dir.path(), "ecdsa", &ecdsa),
                write_server_cert(dir.path(), "ed25519", &ed25519),
            ],
            false,
        )
        .unwrap();

        for (sigalgs, expected) in [("ECDSA+SHA256", &ecdsa.0), ("ed25519", &ed25519.0)] {
            assert!(
                served_certificate(&acceptor, sigalgs).await == *expected,
                "a client offering {sigalgs} must be shown the matching certificate"
            );
        }
    }

    /// Asserts that `certs` are refused with an error that says `what` and
    /// names the certificates of `first` and `second`.
    fn assert_refused(certs: &[ServerCert], what: &str, first: &ServerCert, second: &ServerCert) {
        let Err(err) = Acceptor::new(certs, false) else {
            panic!("{certs:?} must be refused");
        };
        let msg = err.to_string();
        assert!(
            msg.contains(what)
                && msg.contains(&*first.cert.to_string_lossy())
                && msg.contains(&*second.cert.to_string_lossy()),
            "unexpected error for {certs:?}: {err:#}"
        );
    }

    #[test]
    fn refuses_two_certificates_of_the_same_key_type() {
        let dir = tempfile::tempdir().unwrap();
        let p256 = write_server_cert(dir.path(), "p256", &identity("p256", None));
        let p384 = identity_with_key("p384", ec_key(openssl::nid::Nid::SECP384R1), None);
        let p384 = write_server_cert(dir.path(), "p384", &p384);

        for (first, second) in [(&p256, &p384), (&p384, &p256)] {
            let certs = [first.clone(), second.clone()];
            assert_refused(&certs, "keys of the same type", first, second);
        }
    }

    #[test]
    fn refuses_two_certificates_of_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let p256 = identity("p256", None);
        let renewed = identity_with_key("p256-renewed", p256.1.clone(), None);
        let p256 = write_server_cert(dir.path(), "p256", &p256);
        let renewed = write_server_cert(dir.path(), "p256-renewed", &renewed);

        for second in [&renewed, &p256] {
            let certs = [p256.clone(), second.clone()];
            assert_refused(&certs, "have the same key", &p256, second);
        }
    }

    #[test]
    fn refuses_a_certificate_path_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;

        let cert = ServerCert {
            cert: std::ffi::OsStr::from_bytes(b"/nonexistent/\xff.pem").into(),
            key: "/nonexistent/key.pem".into(),
        };
        let Err(err) = Acceptor::new(std::slice::from_ref(&cert), false) else {
            panic!("{cert:?} must be refused");
        };
        assert_eq!(
            err.to_string(),
            format!("certificate path {} is not UTF-8", cert.cert.display())
        );
    }

    #[test]
    fn connector_refuses_a_client_certificate_path_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;

        let not_utf8 = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"/nonexistent/\xff"));
        let utf8 = std::path::PathBuf::from("/nonexistent/file.pem");
        for (client_cert, expected) in [
            (
                ClientCert {
                    cert: not_utf8.clone(),
                    key: utf8.clone(),
                },
                format!(
                    "client certificate path {} is not UTF-8",
                    not_utf8.display()
                ),
            ),
            (
                ClientCert {
                    cert: utf8.clone(),
                    key: not_utf8.clone(),
                },
                format!("client key path {} is not UTF-8", not_utf8.display()),
            ),
        ] {
            let Err(err) = Connector::new(&Roots::System, Some(&client_cert), None) else {
                panic!("{client_cert:?} must be refused");
            };
            assert_eq!(err.to_string(), expected);
        }
    }

    #[test]
    fn refuses_an_empty_list_of_certificates() {
        let Err(err) = Acceptor::new(&[], false) else {
            panic!("an acceptor without a certificate must be refused");
        };
        assert!(
            format!("{err:#}").contains("no server certificate"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn names_the_pair_that_does_not_match() {
        let dir = tempfile::tempdir().unwrap();
        let ed25519 = |cn| identity_with_key(cn, PKey::generate_ed25519().unwrap(), None);
        let good = write_server_cert(dir.path(), "good", &identity("good", None));
        let other = write_server_cert(dir.path(), "other", &ed25519("other"));
        let bad = write_server_cert(dir.path(), "bad", &ed25519("bad"));

        // a key of the same type, and the earlier pair's key of another type
        for key in [&other.key, &good.key] {
            let bad = ServerCert {
                cert: bad.cert.clone(),
                key: key.clone(),
            };
            let Err(err) = Acceptor::new(&[good.clone(), bad.clone()], false) else {
                panic!("{bad:?} must be refused");
            };
            assert_eq!(
                format!("{err}"),
                format!(
                    "certificate {} and key {} do not match",
                    bad.cert.display(),
                    bad.key.display()
                )
            );
        }
    }

    #[tokio::test]
    async fn loads_chain_combined_and_trusted_files() {
        let dir = tempfile::tempdir().unwrap();
        let ca = identity("ca", None);
        let leaf = identity("leaf", Some(&ca));
        let chain = write_server_cert(dir.path(), "chain", &leaf);
        let leaf_pem = leaf.0.to_pem().unwrap();
        let ca_pem = ca.0.to_pem().unwrap();
        std::fs::write(&chain.cert, [&leaf_pem[..], &ca_pem].concat()).unwrap();
        let combined = dir.path().join("combined.pem");
        let key_pem = leaf.1.private_key_to_pem_pkcs8().unwrap();
        std::fs::write(&combined, [&leaf_pem[..], &ca_pem, &key_pem].concat()).unwrap();
        // without trust settings, a TRUSTED CERTIFICATE has the plain encoding
        let trusted_pem = String::from_utf8(leaf_pem)
            .unwrap()
            .replace("CERTIFICATE-----", "TRUSTED CERTIFICATE-----");
        let trusted = ServerCert {
            cert: dir.path().join("trusted.pem"),
            key: chain.key.clone(),
        };
        std::fs::write(&trusted.cert, [trusted_pem.as_bytes(), &ca_pem].concat()).unwrap();

        for server_cert in [
            chain,
            ServerCert {
                cert: combined.clone(),
                key: combined,
            },
            trusted,
        ] {
            let acceptor = Acceptor::new(std::slice::from_ref(&server_cert), false)
                .unwrap_or_else(|e| panic!("{server_cert:?} must load: {e:#}"));
            assert!(
                served_certificate(&acceptor, "ECDSA+SHA256").await == leaf.0,
                "{server_cert:?} must serve its first certificate"
            );
        }
    }

    fn write_ca(dir: &std::path::Path, cert: &X509) -> std::path::PathBuf {
        let path = dir.join("server-ca-file");
        std::fs::write(&path, cert.to_pem().unwrap()).unwrap();
        path
    }

    /// Whether `store` will vouch for `leaf`.
    fn accepts(store: &X509StoreRef, leaf: &X509) -> bool {
        let chain = openssl::stack::Stack::new().unwrap();
        X509StoreContext::new()
            .unwrap()
            .init(store, leaf, &chain, |c| {
                Ok(c.verify_cert().unwrap_or(false))
            })
            .unwrap()
    }

    #[test]
    fn trusts_only_the_configured_authority() {
        let dir = tempfile::tempdir().unwrap();
        let ca_a = identity("ca-a", None);
        let ca_b = identity("ca-b", None);
        let leaf_a = identity("leaf-a", Some(&ca_a));
        let leaf_b = identity("leaf-b", Some(&ca_b));

        let store = exclusive_ca_store(&write_ca(dir.path(), &ca_a.0)).unwrap();

        assert!(accepts(&store, &leaf_a.0), "the configured CA must vouch");
        assert!(!accepts(&store, &leaf_b.0), "no other authority may vouch");
    }

    /// The point of the helper: `set_ca_file` would leave an already loaded
    /// authority trusted next to the configured CA. For `SslConnector`, which
    /// pre-loads the default verify paths, that authority is the whole public
    /// PKI.
    #[test]
    fn replaces_the_system_bundle_rather_than_extending_it() {
        let dir = tempfile::tempdir().unwrap();
        let configured = identity("configured-ca", None);
        let preloaded = identity("preloaded-ca", None);
        let leaf = identity("leaf", Some(&preloaded));

        let mut builder =
            openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls_client()).unwrap();
        // Stands in for the system bundle the builder pre-loads, so the test
        // does not depend on the host having one.
        builder.cert_store_mut().add_cert(preloaded.0).unwrap();
        builder.set_cert_store(exclusive_ca_store(&write_ca(dir.path(), &configured.0)).unwrap());

        let ctx = builder.build().into_context();
        assert_eq!(
            ctx.cert_store().all_certificates().len(),
            1,
            "only the configured CA may remain in the store"
        );
        assert!(
            !accepts(ctx.cert_store(), &leaf.0),
            "a pre-loaded authority must not survive"
        );
    }

    /// Rejecting inside the verify callback must abort before we send our own
    /// certificate; rejecting after the handshake would already have leaked it.
    #[tokio::test]
    async fn a_refused_server_never_sees_our_client_certificate() {
        for reject in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let server = identity("srv", None);
            let client = identity("cli", None);
            let client_cert = ClientCert {
                cert: dir.path().join("cli.pem"),
                key: dir.path().join("cli.key"),
            };
            std::fs::write(&client_cert.cert, client.0.to_pem().unwrap()).unwrap();
            std::fs::write(
                &client_cert.key,
                client.1.private_key_to_pem_pkcs8().unwrap(),
            )
            .unwrap();

            let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
            acceptor.set_certificate(&server.0).unwrap();
            acceptor.set_private_key(&server.1).unwrap();
            // any client certificate is fine, so one that was sent is kept
            // even when the handshake fails afterwards
            acceptor.set_verify_callback(SslVerifyMode::PEER, |_ok, _ctx| true);
            let acceptor = acceptor.build();

            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let saw_client_cert = tokio::spawn(async move {
                let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
                let mut tls = tokio_openssl::SslStream::new(ssl, theirs).unwrap();
                let _ = Pin::new(&mut tls).accept().await;
                tls.ssl().peer_certificate().is_some()
            });

            let verify: Verify = std::sync::Arc::new(move |_cert, _chain_ok| !reject);
            let connector = Connector::new(&Roots::System, Some(&client_cert), Some(verify));
            let handshake = connector.unwrap().connect("srv", false, ours).await;

            assert_eq!(handshake.is_err(), reject);
            assert_eq!(
                saw_client_cert.await.unwrap(),
                !reject,
                "reject={reject}: the server must only see our certificate when we accept it"
            );
        }
    }

    /// Returns how many sessions `acceptor` hands a client for resumption.
    /// `client` is the certificate the client presents and the CA to verify
    /// it against.
    async fn sessions_handed_out(acceptor: &Acceptor, client: Option<(&Identity, &X509)>) -> usize {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let acceptor = acceptor.clone();
        let cas = client.map(|(_, ca)| vec![Certificate(ca.clone())]);
        let server =
            tokio::spawn(async move { acceptor.accept(cas.as_deref(), theirs).await.map(drop) });

        let sessions = std::sync::Arc::new(AtomicUsize::new(0));
        let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        if let Some(((cert, key), _)) = client {
            connector.set_certificate(cert).unwrap();
            connector.set_private_key(key).unwrap();
        }
        connector.set_session_cache_mode(
            openssl::ssl::SslSessionCacheMode::CLIENT
                | openssl::ssl::SslSessionCacheMode::NO_INTERNAL,
        );
        let seen = std::sync::Arc::clone(&sessions);
        connector.set_new_session_callback(move |_, _| {
            seen.fetch_add(1, Ordering::Relaxed);
        });
        let ssl = connector
            .build()
            .configure()
            .unwrap()
            .verify_hostname(false)
            .into_ssl("srv")
            .unwrap();
        let mut tls = tokio_openssl::SslStream::new(ssl, ours).unwrap();
        Pin::new(&mut tls).connect().await.unwrap();
        // the sessions arrive after the handshake
        let _ = tokio::io::AsyncReadExt::read(&mut tls, &mut [0u8; 1]).await;
        server
            .await
            .unwrap()
            .unwrap_or_else(|e| panic!("server side of the handshake failed: {e:#}"));
        sessions.load(Ordering::Relaxed)
    }

    #[tokio::test]
    async fn hands_out_no_session_when_it_requires_a_client_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let server = write_server_cert(dir.path(), "srv", &identity("srv", None));
        let ca = identity("client-ca", None);
        let client = identity("cli", Some(&ca));

        let plain = Acceptor::new(std::slice::from_ref(&server), false).unwrap();
        assert!(
            sessions_handed_out(&plain, None).await > 0,
            "without client certificates a session can be resumed"
        );
        let mtls = Acceptor::new(std::slice::from_ref(&server), true).unwrap();
        assert_eq!(
            sessions_handed_out(&mtls, Some((&client, &ca.0))).await,
            0,
            "a resumed session would skip the client certificate check"
        );
    }

    #[test]
    fn subject_escapes_what_the_certificate_says() {
        for (cn, expected) in [
            ("host", r#"CN="host""#),
            ("caf\u{e9}", "CN=\"caf\u{e9}\""),
            ("a\n2026 INFO forged", r#"CN="a\n2026 INFO forged""#),
            ("a\0b", r#"CN="a\0b""#),
            (r#"a", O="admin"#, r#"CN="a\", O=\"admin""#),
        ] {
            let subject = Certificate(identity(cn, None).0).subject();
            assert_eq!(subject, expected, "subject of a certificate for {cn:?}");
        }
    }

    #[test]
    fn sha256_matches_a_known_digest() {
        assert_eq!(
            data_encoding::HEXLOWER.encode(&sha256(b"abc").unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_fails_when_no_provider_offers_it() {
        const CHILD: &str = "VARLINK_HTTP_CORE_TEST_NO_SHA256";
        if std::env::var_os(CHILD).is_some() {
            let result = sha256(b"abc");
            assert!(result.is_err(), "SHA-256 without a provider: {result:?}");
            return;
        }
        // the provider configuration is process-wide, so run in a child
        // whose OpenSSL loads only the base provider, which has no digests
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("openssl.cnf");
        std::fs::write(
            &conf,
            "openssl_conf = init\n[init]\nproviders = providers\n\
             [providers]\nbase = base\n[base]\nactivate = 1\n",
        )
        .unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tls::openssl::tests::sha256_fails_when_no_provider_offers_it",
            ])
            .env(CHILD, "1")
            .env("OPENSSL_CONF", &conf)
            .output()
            .unwrap();
        assert!(
            output.status.success() && output.stdout.windows(8).any(|w| w == b"1 passed"),
            "the child test failed: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[test]
    fn rejects_a_file_holding_no_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server-ca-file");
        std::fs::write(&path, b"not a certificate\n").unwrap();

        let Err(err) = exclusive_ca_store(&path) else {
            panic!("a file holding no certificate must be refused");
        };
        assert!(
            format!("{err:#}").contains("no PEM certificate"),
            "unexpected error: {err:#}"
        );
    }
}
