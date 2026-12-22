// SPDX-License-Identifier: LGPL-2.1-or-later

//! The rustls backend of [`crate::tls`], with aws-lc-rs for the crypto.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

use anyhow::{Context, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore,
    ServerConfig, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite};
use x509_cert::der::Decode;

use super::{ClientCert, Roots, ServerCert, Verify};
use crate::{TLS_CHANNEL_BINDING_LABEL, TLS_CHANNEL_BINDING_LEN, TlsChannelBinding};

/// An established TLS session over `S`.
pub type Stream<S> = tokio_rustls::TlsStream<S>;

fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

    Arc::clone(&PROVIDER)
}

/// Makes aws-lc-rs the process default of rustls. Call it in a test before
/// a rustls client that picks no provider itself is used.
#[cfg(any(test, feature = "test-helpers"))]
pub fn install_default_provider() {
    // an error means one is installed already
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// An X.509 certificate.
#[derive(Clone)]
pub struct Certificate(CertificateDer<'static>);

impl Certificate {
    /// Parses every certificate in `pem`. A PEM without any certificate is
    /// an empty vector, not an error.
    ///
    /// # Errors
    /// Returns an error if a certificate in `pem` is malformed or a
    /// `TRUSTED CERTIFICATE`.
    pub fn from_pem_bundle(pem: &[u8]) -> anyhow::Result<Vec<Self>> {
        certificates_from_pem(pem)?
            .into_iter()
            .map(|der| {
                // a CertificateDer is not parsed until it is used
                webpki::EndEntityCert::try_from(&der).context("parsing certificate")?;
                Ok(Self(der))
            })
            .collect()
    }

    /// Returns the fingerprint of the public key: base64 of the SHA-256
    /// digest of the DER-encoded `SubjectPublicKeyInfo`, which is what
    /// `curl --pinnedpubkey sha256//…` expects.
    ///
    /// # Errors
    /// Returns an error if the certificate cannot be parsed.
    pub fn public_key_pin(&self) -> anyhow::Result<String> {
        let cert = webpki::EndEntityCert::try_from(&self.0).context("parsing certificate")?;
        Ok(super::base64(&sha256(&cert.subject_public_key_info())?))
    }

    /// Returns whether the certificate names itself as its own issuer.
    #[must_use]
    pub fn is_self_signed(&self) -> bool {
        webpki::EndEntityCert::try_from(&self.0).is_ok_and(|c| c.issuer() == c.subject())
    }

    /// Returns the subject as text, like `CN="host", O="org"`. The values
    /// are quoted and escaped, so the text is safe to log.
    #[must_use]
    pub fn subject(&self) -> String {
        use x509_cert::der::oid::db::DB;
        use x509_cert::der::{Tag, Tagged};

        let Ok(cert) = x509_cert::Certificate::from_der(&self.0) else {
            return String::new();
        };
        // not the Display of the name: that is RFC 4514, which is in
        // reverse order and not what the openssl backend shows
        let rdns = &cert.tbs_certificate.subject.0;
        rdns.iter()
            .flat_map(|rdn| rdn.0.iter())
            .map(|attr| {
                if !matches!(
                    attr.value.tag(),
                    Tag::PrintableString | Tag::Utf8String | Tag::Ia5String | Tag::TeletexString
                ) {
                    // `<oid>=#<hex>`
                    return attr.to_string();
                }
                let name = DB
                    .find_names_for_oid(attr.oid)
                    .min_by_key(|name| name.len())
                    .map_or_else(|| attr.oid.to_string(), str::to_ascii_uppercase);
                // lossy is fine, this is for logs
                let val = String::from_utf8_lossy(attr.value.value());
                // the peer picks the value: unescaped, a newline in it
                // would start a log line of its own
                format!("{name}={val:?}")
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
    let buf = [0u8; TLS_CHANNEL_BINDING_LEN];
    let label = TLS_CHANNEL_BINDING_LABEL.as_bytes();
    let buf = match stream {
        Stream::Client(s) => s.get_ref().1.export_keying_material(buf, label, Some(&[])),
        Stream::Server(s) => s.get_ref().1.export_keying_material(buf, label, Some(&[])),
    }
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
    let leaf = stream.get_ref().1.peer_certificates()?.first()?;
    Some(Certificate(leaf.clone().into_owned()))
}

/// Returns the certificates in `pem`, in the order they have there.
fn certificates_from_pem(pem: &[u8]) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    const TRUSTED: &[u8] = b"-----BEGIN TRUSTED CERTIFICATE-----";

    // The PEM reader of rustls skips this label without an error, and a
    // CA that silently goes missing from a bundle is hard to find. The
    // openssl backend reads it like a plain certificate.
    if pem.windows(TRUSTED.len()).any(|window| window == TRUSTED) {
        bail!(
            "a TRUSTED CERTIFICATE is not supported with rustls, \
             `openssl x509 -in FILE -out NEW` converts it"
        );
    }
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .context("decoding PEM")
}

/// Returns the certificates in the PEM file `path`, at least one.
fn certificates_from_file(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let certs = certificates_from_pem(&std::fs::read(path)?)?;
    if certs.is_empty() {
        bail!("no PEM certificate found");
    }
    Ok(certs)
}

/// Loads a PEM certificate chain and its key.
fn load_identity(cert_path: &Path, key_path: &Path) -> anyhow::Result<Arc<CertifiedKey>> {
    let chain = certificates_from_file(cert_path)
        .with_context(|| format!("loading certificate {}", cert_path.display()))?;
    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("loading key {}", key_path.display()))?;
    let key = provider()
        .key_provider
        .load_private_key(key)
        .with_context(|| format!("loading key {}", key_path.display()))?;
    let identity = CertifiedKey::new(chain, key);
    identity.keys_match().with_context(|| {
        format!(
            "certificate {} and key {} do not match",
            cert_path.display(),
            key_path.display()
        )
    })?;
    Ok(Arc::new(identity))
}

/// Rejects every client certificate.
#[derive(Debug)]
struct RejectAllClients(WebPkiSupportedAlgorithms);

impl ClientCertVerifier for RejectAllClients {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Err(CertificateError::UnknownIssuer.into())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // what the client is asked to sign with, so it has to be real
        self.0.supported_schemes()
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // not reached, the certificate is refused first
        Err(CertificateError::UnknownIssuer.into())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // not reached, the certificate is refused first
        Err(CertificateError::UnknownIssuer.into())
    }
}

/// Returns a verifier that accepts the client certificates `cas` vouch for,
/// and none without a CA.
fn client_cert_verifier(cas: &[Certificate]) -> anyhow::Result<Arc<dyn ClientCertVerifier>> {
    let mut roots = RootCertStore::empty();
    for ca in cas {
        roots
            .add(CertificateDer::from(ca.0.as_ref()))
            .context("adding a client CA")?;
    }
    // WebPkiClientVerifier refuses to be built without a root, but mTLS
    // without a CA is valid and rejects every client
    if roots.is_empty() {
        return Ok(Arc::new(RejectAllClients(
            provider().signature_verification_algorithms,
        )));
    }
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .context("building the client certificate verifier")?;
    Ok(verifier)
}

/// The certificate resolver of the [`Acceptor`]. Selects the certificate
/// by signature algorithm: the first one whose key signs with an
/// algorithm the client can verify.
#[derive(Debug)]
struct ResolveBySignatureScheme(Vec<Arc<CertifiedKey>>);

impl ResolveBySignatureScheme {
    /// Loads the PEM certificate chain and key of each of `certs`.
    ///
    /// # Errors
    /// Returns an error if a pair cannot be loaded or does not match, or two
    /// certificates have the same key or keys of the same type.
    fn load(certs: &[ServerCert]) -> anyhow::Result<Self> {
        let mut loaded: Vec<(&Path, Arc<CertifiedKey>)> = Vec::with_capacity(certs.len());
        for pair in certs {
            let identity = load_identity(&pair.cert, &pair.key)?;
            // rustls could serve several certificates per key type, but the
            // openssl backend cannot and the two must not differ in what
            // they accept
            for (earlier_cert, earlier) in &loaded {
                // load_identity checked that each key is the one of its
                // certificate
                if earlier.key.public_key() == identity.key.public_key() {
                    bail!(
                        "certificates {} and {} have the same key",
                        earlier_cert.display(),
                        pair.cert.display()
                    );
                }
                if earlier.key.algorithm() == identity.key.algorithm() {
                    bail!(
                        "certificates {} and {} have keys of the same type, \
                         and only one certificate per key type can be served",
                        earlier_cert.display(),
                        pair.cert.display()
                    );
                }
            }
            loaded.push((&pair.cert, identity));
        }
        Ok(Self(
            loaded.into_iter().map(|(_, identity)| identity).collect(),
        ))
    }
}

impl ResolvesServerCert for ResolveBySignatureScheme {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let offered = client_hello.signature_schemes();
        self.0
            .iter()
            .find(|identity| identity.key.choose_scheme(offered).is_some())
            .cloned()
    }
}

/// The server side of TLS: certificates and their keys, TLS 1.3 only.
#[derive(Clone)]
pub struct Acceptor(ClientCerts);

/// Whether an [`Acceptor`] asks its clients for a certificate.
#[derive(Clone)]
enum ClientCerts {
    /// No client certificate is asked for. Holds the configuration all
    /// handshakes share.
    NotAsked(Arc<ServerConfig>),
    /// A client certificate is required. Holds the server certificates, for
    /// the configuration of each handshake.
    Required(Arc<ResolveBySignatureScheme>),
}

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
        let identities = Arc::new(ResolveBySignatureScheme::load(certs)?);
        if require_client_cert {
            return Ok(Self(ClientCerts::Required(identities)));
        }
        let config = Self::config_builder()?
            .with_no_client_auth()
            .with_cert_resolver(identities);
        Ok(Self(ClientCerts::NotAsked(Arc::new(config))))
    }

    fn config_builder() -> anyhow::Result<rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier>>
    {
        // export_keying_material for the channel binding requires 1.3
        ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("TLS server configuration")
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
        let config = match &self.0 {
            ClientCerts::NotAsked(config) => Arc::clone(config),
            // a configuration per handshake, the CAs come with each one
            ClientCerts::Required(identities) => {
                let verifier = client_cert_verifier(client_cas.unwrap_or_default())?;
                let mut config = Self::config_builder()?
                    .with_client_cert_verifier(verifier)
                    .with_cert_resolver(Arc::clone(identities) as Arc<dyn ResolvesServerCert>);
                // a resumed session would not check the client certificate
                // again
                config.send_tls13_tickets = 0;
                config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
                Arc::new(config)
            }
        };
        let stream = tokio_rustls::TlsAcceptor::from(config)
            .accept(stream)
            .await
            .context("TLS handshake failed")?;
        Ok(Stream::Server(stream))
    }
}

/// Checks the server certificate for [`Connector`]. Wraps the
/// verifier of rustls, which cannot do three things we need: run a
/// [`Verify`] callback, skip only the hostname check, and run without
/// any root certificates.
struct ServerVerifier {
    /// The chain validation of rustls, `None` without any root certificate.
    webpki: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
    verify_hostname: bool,
    verify: Option<Verify>,
    /// Whether the chain validated, for [`Connector::connect`] to return.
    validated: Arc<AtomicBool>,
}

impl std::fmt::Debug for ServerVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerVerifier").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let chain = match &self.webpki {
            Some(webpki) => webpki
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .map(|_| ()),
            None => Err(CertificateError::UnknownIssuer.into()),
        };
        let chain = match chain {
            // the name is checked last, so the chain itself validated
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) if !self.verify_hostname => Ok(()),
            other => other,
        };
        self.validated.store(chain.is_ok(), Ordering::Relaxed);

        match &self.verify {
            None => chain?,
            Some(verify) => {
                let cert = Certificate(end_entity.clone().into_owned());
                if !verify(&cert, chain.is_ok()) {
                    return Err(chain.err().unwrap_or_else(|| {
                        rustls::Error::General("server certificate refused".into())
                    }));
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn root_store(roots: &Roots) -> anyhow::Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    match roots {
        Roots::System => {
            // unreadable or unparsable system certificates are skipped,
            // one bad file must not take TLS down
            let loaded = rustls_native_certs::load_native_certs();
            store.add_parsable_certificates(loaded.certs);
        }
        Roots::Exclusive(path) => {
            let certs = certificates_from_file(path)
                .with_context(|| format!("reading CA certificate {}", path.display()))?;
            for cert in certs {
                store
                    .add(cert)
                    .with_context(|| format!("adding a certificate from {}", path.display()))?;
            }
        }
    }
    Ok(store)
}

/// Returns a verifier that accepts the server certificates `roots` vouch
/// for.
///
/// # Errors
/// Returns an error if `roots` is empty.
fn server_cert_verifier(
    roots: RootCertStore,
) -> anyhow::Result<Arc<rustls::client::WebPkiServerVerifier>> {
    rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .context("building the server certificate verifier")
}

/// The client side of TLS. Building one is expensive, so reuse it.
#[derive(Clone)]
pub struct Connector {
    webpki: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    identity: Option<Arc<CertifiedKey>>,
    verify: Option<Verify>,
}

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
        let identity = client_cert
            .map(|ClientCert { cert, key }| {
                load_identity(cert, key).context("loading client certificate")
            })
            .transpose()?;
        let roots = root_store(roots)?;
        let cert_verifier = if roots.is_empty() {
            // nothing validates without a root, but a `Verify` may still
            // accept a pinned certificate
            None
        } else {
            Some(server_cert_verifier(roots)?)
        };
        Ok(Self {
            webpki: cert_verifier,
            identity,
            verify,
        })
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
        // the verifier reports back per connection, so the config is too
        let validated = Arc::new(AtomicBool::new(false));
        let verifier = Arc::new(ServerVerifier {
            webpki: self.webpki.clone(),
            algorithms: provider().signature_verification_algorithms,
            verify_hostname,
            verify: self.verify.clone(),
            validated: Arc::clone(&validated),
        });
        let builder = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("TLS configure")?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let config = match &self.identity {
            Some(identity) => builder
                .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(Arc::clone(identity)))),
            None => builder.with_no_client_auth(),
        };

        let name = ServerName::try_from(domain.to_owned()).context("TLS setup")?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await?;
        Ok((Stream::Client(stream), validated.load(Ordering::Relaxed)))
    }
}

/// Returns the SHA-256 digest of `data`.
///
/// # Errors
/// Never fails with this backend, the openssl one can.
pub fn sha256(data: &[u8]) -> anyhow::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref());
    Ok(out)
}

/// Returns the HMAC-SHA256 of `msg` under `key`.
///
/// # Errors
/// Never fails with this backend, the openssl one can.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> anyhow::Result<[u8; 32]> {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::hmac::sign(&key, msg).as_ref());
    Ok(out)
}

/// Fills `buf` with cryptographically secure random bytes.
///
/// # Errors
/// Returns an error if the system has no randomness to give.
pub fn random_bytes(buf: &mut [u8]) -> anyhow::Result<()> {
    use aws_lc_rs::rand::SecureRandom;

    aws_lc_rs::rand::SystemRandom::new()
        .fill(buf)
        .context("reading random bytes")
}

/// Compares `a` and `b` in time that depends only on their length.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::PrivatePkcs8KeyDer;

    use super::*;

    struct Identity {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        cert: rcgen::Certificate,
    }

    impl Identity {
        fn der(&self) -> CertificateDer<'static> {
            self.cert.der().clone()
        }

        fn key_der(&self) -> PrivateKeyDer<'static> {
            PrivatePkcs8KeyDer::from(self.key.serialize_der()).into()
        }
    }

    /// Returns a throwaway P-256 CA, or a leaf for the host `cn` signed by
    /// `issuer` when one is given.
    fn identity(cn: &str, issuer: Option<&Identity>) -> Identity {
        identity_with_key(cn, key(&rcgen::PKCS_ECDSA_P256_SHA256), issuer)
    }

    /// Returns a fresh key for `algorithm`.
    fn key(algorithm: &'static rcgen::SignatureAlgorithm) -> rcgen::KeyPair {
        rcgen::KeyPair::generate_for(algorithm).unwrap()
    }

    /// Returns what [`identity`] does, with `key` instead of a fresh P-256
    /// key.
    fn identity_with_key(cn: &str, key: rcgen::KeyPair, issuer: Option<&Identity>) -> Identity {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let cert = if let Some(ca) = issuer {
            let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
            params.signed_by(&key, &issuer).unwrap()
        } else {
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.self_signed(&key).unwrap()
        };
        Identity { params, key, cert }
    }

    /// Writes `identity` to `dir` as `<name>.pem` and `<name>.key`.
    fn write_server_cert(dir: &Path, name: &str, identity: &Identity) -> ServerCert {
        let server_cert = ServerCert {
            cert: dir.join(format!("{name}.pem")),
            key: dir.join(format!("{name}.key")),
        };
        std::fs::write(&server_cert.cert, identity.cert.pem()).unwrap();
        std::fs::write(&server_cert.key, identity.key.serialize_pem()).unwrap();
        server_cert
    }

    /// Writes the certificate of `ca` to `dir` as `<name>.pem`.
    fn write_ca(dir: &Path, name: &str, ca: &Identity) -> Roots {
        let path = dir.join(format!("{name}.pem"));
        std::fs::write(&path, ca.cert.pem()).unwrap();
        Roots::Exclusive(path)
    }

    /// Accepts every server certificate. Offers only these signature
    /// schemes to the server.
    #[derive(Debug)]
    struct AnyServer(Vec<SignatureScheme>);

    impl ServerCertVerifier for AnyServer {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let algorithms = provider().signature_verification_algorithms;
            rustls::crypto::verify_tls12_signature(message, cert, dss, &algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let algorithms = provider().signature_verification_algorithms;
            rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.clone()
        }
    }

    /// What a plain rustls client that trusts every server learns from a
    /// handshake with an [`Acceptor`].
    struct Seen {
        certificate: CertificateDer<'static>,
        sessions: u32,
    }

    /// Connects a plain rustls client that offers only `schemes` and
    /// presents `client`, to an `acceptor` that verifies it against
    /// `client_cas`.
    async fn handshake_with(
        acceptor: &Acceptor,
        schemes: &[SignatureScheme],
        client: Option<&Identity>,
        client_cas: Option<Vec<Certificate>>,
    ) -> Seen {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let acceptor = acceptor.clone();
        let server = tokio::spawn(async move {
            acceptor
                .accept(client_cas.as_deref(), theirs)
                .await
                .map(drop)
        });

        let builder = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServer(schemes.to_vec())));
        let config = match client {
            Some(client) => builder
                .with_client_auth_cert(vec![client.der()], client.key_der())
                .unwrap(),
            None => builder.with_no_client_auth(),
        };

        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("srv").unwrap(), ours)
            .await
            .unwrap_or_else(|e| panic!("handshake offering {schemes:?} failed: {e}"));
        // the sessions arrive after the handshake, so read until the server
        // hangs up
        let _ = tokio::io::AsyncReadExt::read(&mut tls, &mut [0u8; 1]).await;
        server
            .await
            .unwrap()
            .unwrap_or_else(|e| panic!("server side of the handshake failed: {e:#}"));
        let session = tls.get_ref().1;
        Seen {
            certificate: session.peer_certificates().unwrap()[0].clone(),
            sessions: session.tls13_tickets_received(),
        }
    }

    /// Connects `connector` to `acceptor` and returns what each side made of
    /// the handshake, the client first.
    async fn handshake(
        connector: &Connector,
        domain: &str,
        verify_hostname: bool,
        acceptor: &Acceptor,
        client_cas: Option<Vec<Certificate>>,
    ) -> (anyhow::Result<bool>, anyhow::Result<()>) {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let acceptor = acceptor.clone();
        let server = tokio::spawn(async move {
            let mut tls = acceptor.accept(client_cas.as_deref(), theirs).await?;
            // keeps the session open until the client is done with it
            let _ = tokio::io::AsyncReadExt::read(&mut tls, &mut [0u8; 1]).await;
            Ok(())
        });
        let client = connector
            .connect(domain, verify_hostname, ours)
            .await
            .map(|(_, validated)| validated);
        (client, server.await.unwrap())
    }

    #[tokio::test]
    async fn serves_the_certificate_the_client_can_verify() {
        let dir = tempfile::tempdir().unwrap();
        let ecdsa = identity("ecdsa", None);
        let ed25519 = identity_with_key("ed25519", key(&rcgen::PKCS_ED25519), None);
        let acceptor = Acceptor::new(
            &[
                write_server_cert(dir.path(), "ecdsa", &ecdsa),
                write_server_cert(dir.path(), "ed25519", &ed25519),
            ],
            false,
        )
        .unwrap();

        for (scheme, expected) in [
            (SignatureScheme::ECDSA_NISTP256_SHA256, &ecdsa),
            (SignatureScheme::ED25519, &ed25519),
        ] {
            let seen = handshake_with(&acceptor, &[scheme], None, None).await;
            assert!(
                seen.certificate == expected.der(),
                "a client offering {scheme:?} must be shown the matching certificate"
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
        let p384 = identity_with_key("p384", key(&rcgen::PKCS_ECDSA_P384_SHA384), None);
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
        let same_key = rcgen::KeyPair::from_pem(&p256.key.serialize_pem()).unwrap();
        let renewed = identity_with_key("p256-renewed", same_key, None);
        let p256 = write_server_cert(dir.path(), "p256", &p256);
        let renewed = write_server_cert(dir.path(), "p256-renewed", &renewed);

        for second in [&renewed, &p256] {
            let certs = [p256.clone(), second.clone()];
            assert_refused(&certs, "have the same key", &p256, second);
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
        let ed25519 = |cn| identity_with_key(cn, key(&rcgen::PKCS_ED25519), None);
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
    async fn loads_chain_and_combined_files() {
        let dir = tempfile::tempdir().unwrap();
        let ca = identity("ca", None);
        let leaf = identity("leaf", Some(&ca));
        let chain = write_server_cert(dir.path(), "chain", &leaf);
        let (leaf_pem, ca_pem) = (leaf.cert.pem(), ca.cert.pem());
        std::fs::write(&chain.cert, format!("{leaf_pem}{ca_pem}")).unwrap();
        let combined = dir.path().join("combined.pem");
        let key_pem = leaf.key.serialize_pem();
        std::fs::write(&combined, format!("{leaf_pem}{ca_pem}{key_pem}")).unwrap();
        for server_cert in [
            chain,
            ServerCert {
                cert: combined.clone(),
                key: combined,
            },
        ] {
            let acceptor = Acceptor::new(std::slice::from_ref(&server_cert), false)
                .unwrap_or_else(|e| panic!("{server_cert:?} must load: {e:#}"));
            let schemes = [SignatureScheme::ECDSA_NISTP256_SHA256];
            assert!(
                handshake_with(&acceptor, &schemes, None, None)
                    .await
                    .certificate
                    == leaf.der(),
                "{server_cert:?} must serve its first certificate"
            );
        }
    }

    #[test]
    fn refuses_a_trusted_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (identity("first", None), identity("second", None));
        let trusted = first
            .cert
            .pem()
            .replace("CERTIFICATE-----", "TRUSTED CERTIFICATE-----");
        // after a plain one, where skipping it would go unnoticed
        let pem = format!("{}{trusted}", second.cert.pem());
        let server_cert = write_server_cert(dir.path(), "srv", &first);
        std::fs::write(&server_cert.cert, &pem).unwrap();

        for (what, err) in [
            (
                "a bundle",
                Certificate::from_pem_bundle(pem.as_bytes()).err(),
            ),
            (
                "a server certificate",
                Acceptor::new(std::slice::from_ref(&server_cert), false).err(),
            ),
            (
                "a CA file",
                root_store(&Roots::Exclusive(server_cert.cert.clone())).err(),
            ),
        ] {
            let err = err.unwrap_or_else(|| panic!("{what} must be refused"));
            assert!(
                format!("{err:#}").contains("TRUSTED CERTIFICATE is not supported"),
                "unexpected error for {what}: {err:#}"
            );
        }
    }

    #[tokio::test]
    async fn trusts_only_the_configured_authority() {
        let dir = tempfile::tempdir().unwrap();
        let ca_a = identity("ca-a", None);
        let ca_b = identity("ca-b", None);
        let roots = write_ca(dir.path(), "ca-a", &ca_a);
        let connector = Connector::new(&roots, None, None).unwrap();

        for (ca, name, trusted) in [(&ca_a, "leaf-a", true), (&ca_b, "leaf-b", false)] {
            let leaf = write_server_cert(dir.path(), name, &identity(name, Some(ca)));
            let acceptor = Acceptor::new(&[leaf], false).unwrap();
            let (client, _) = handshake(&connector, name, true, &acceptor, None).await;
            assert_eq!(
                client.ok(),
                trusted.then_some(true),
                "only the configured CA may vouch, trusted={trusted} for {name}"
            );
        }
    }

    #[tokio::test]
    async fn skips_only_the_hostname_check() {
        let dir = tempfile::tempdir().unwrap();
        let ca = identity("ca", None);
        let leaf = write_server_cert(dir.path(), "srv", &identity("srv", Some(&ca)));
        let acceptor = Acceptor::new(&[leaf], false).unwrap();
        let roots = write_ca(dir.path(), "ca", &ca);
        let trusting = Connector::new(&roots, None, None).unwrap();
        let other_roots = write_ca(dir.path(), "other-ca", &identity("other-ca", None));
        let not_trusting = Connector::new(&other_roots, None, None).unwrap();

        for (connector, verify_hostname, accepted) in [
            (&trusting, true, false),
            (&trusting, false, true),
            (&not_trusting, false, false),
        ] {
            let (client, _) =
                handshake(connector, "another-name", verify_hostname, &acceptor, None).await;
            assert_eq!(
                client.ok(),
                accepted.then_some(true),
                "verify_hostname={verify_hostname} for a name the certificate does not have"
            );
        }
    }

    /// Accepts every client certificate and remembers that there was one.
    #[derive(Debug)]
    struct AnyClient(AtomicBool);

    impl ClientCertVerifier for AnyClient {
        fn client_auth_mandatory(&self) -> bool {
            false
        }

        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _now: UnixTime,
        ) -> Result<ClientCertVerified, rustls::Error> {
            self.0.store(true, Ordering::Relaxed);
            Ok(ClientCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let algorithms = provider().signature_verification_algorithms;
            rustls::crypto::verify_tls12_signature(message, cert, dss, &algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let algorithms = provider().signature_verification_algorithms;
            rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[tokio::test]
    async fn a_refused_server_never_sees_our_client_certificate() {
        // Rejecting inside the verifier must abort before we send our own
        // certificate; rejecting after the handshake would already have
        // leaked it.
        for reject in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let server = identity("srv", None);
            let client = write_server_cert(dir.path(), "cli", &identity("cli", None));
            let client_cert = ClientCert {
                cert: client.cert,
                key: client.key,
            };

            let saw_client_cert = Arc::new(AnyClient(AtomicBool::new(false)));
            let config = ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_client_cert_verifier(
                    Arc::clone(&saw_client_cert) as Arc<dyn ClientCertVerifier>
                )
                .with_single_cert(vec![server.der()], server.key_der())
                .unwrap();

            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let _ = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                    .accept(theirs)
                    .await;
            });

            let verify: Verify = Arc::new(move |_cert, _chain_ok| !reject);
            let connector = Connector::new(&Roots::System, Some(&client_cert), Some(verify));
            let handshake = connector.unwrap().connect("srv", false, ours).await;
            assert_eq!(handshake.is_err(), reject);
            drop(handshake);
            server.await.unwrap();

            assert_eq!(
                saw_client_cert.0.load(Ordering::Relaxed),
                !reject,
                "reject={reject}: the server must only see our certificate when we accept it"
            );
        }
    }

    #[tokio::test]
    async fn hands_out_no_session_when_it_requires_a_client_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let server = write_server_cert(dir.path(), "srv", &identity("srv", None));
        let ca = identity("client-ca", None);
        let client = identity("cli", Some(&ca));
        let schemes = [SignatureScheme::ECDSA_NISTP256_SHA256];

        let plain = Acceptor::new(std::slice::from_ref(&server), false).unwrap();
        assert!(
            handshake_with(&plain, &schemes, None, None).await.sessions > 0,
            "without client certificates a session can be resumed"
        );
        let mtls = Acceptor::new(std::slice::from_ref(&server), true).unwrap();
        let cas = vec![Certificate(ca.der())];
        assert_eq!(
            handshake_with(&mtls, &schemes, Some(&client), Some(cas))
                .await
                .sessions,
            0,
            "a resumed session would skip the client certificate check"
        );
    }

    #[tokio::test]
    async fn requires_a_client_certificate_from_a_given_authority() {
        let dir = tempfile::tempdir().unwrap();
        let server = write_server_cert(dir.path(), "srv", &identity("srv", None));
        let acceptor = Acceptor::new(&[server], true).unwrap();
        let ca = identity("client-ca", None);
        let client = write_server_cert(dir.path(), "cli", &identity("cli", Some(&ca)));
        let client_cert = ClientCert {
            cert: client.cert,
            key: client.key,
        };
        let verify: Verify = Arc::new(|_cert, _chain_ok| true);
        let connector = Connector::new(&Roots::System, Some(&client_cert), Some(verify)).unwrap();

        let other_ca = Certificate(identity("other-ca", None).der());
        for (what, cas, accepted) in [
            ("no CA", None, false),
            ("an empty list of CAs", Some(vec![]), false),
            ("another CA", Some(vec![other_ca]), false),
            (
                "the CA of the client",
                Some(vec![Certificate(ca.der())]),
                true,
            ),
        ] {
            let (_, server) = handshake(&connector, "srv", false, &acceptor, cas).await;
            assert_eq!(server.is_ok(), accepted, "with {what}: {server:?}");
        }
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
            let mut params = rcgen::CertificateParams::default();
            params.distinguished_name = rcgen::DistinguishedName::new();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, cn);
            let cert = params
                .self_signed(&key(&rcgen::PKCS_ECDSA_P256_SHA256))
                .unwrap();
            let subject = Certificate(cert.der().clone()).subject();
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
    fn rejects_a_file_holding_no_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server-ca-file");
        std::fs::write(&path, b"not a certificate\n").unwrap();

        let Err(err) = root_store(&Roots::Exclusive(path)) else {
            panic!("a file holding no certificate must be refused");
        };
        assert!(
            format!("{err:#}").contains("no PEM certificate"),
            "unexpected error: {err:#}"
        );
    }
}
