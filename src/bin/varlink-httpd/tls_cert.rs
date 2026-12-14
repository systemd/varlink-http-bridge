// SPDX-License-Identifier: LGPL-2.1-or-later

//! Self-signed server certificate management.
//!
//! TLS is mandatory for TCP listeners, so an operator who provides no
//! `--cert`/`--key` (or no certificate credential) still needs
//! one. Rather than refusing to start, the bridge generates long-lived
//! self-signed certificates on first run and persists them alongside
//! their keys, mirroring how `sshd` treats host keys: one with an
//! ML-DSA-87 key, which with OpenSSL needs a build against 3.5 or newer,
//! and one with a P-384 key for clients without ML-DSA.
//!
//! They chain to nothing, so clients must pin them. The pin covers the
//! public key, not the certificate, so regenerating a certificate from the
//! same key keeps every existing pin valid.

use anyhow::{Context, bail};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use varlink_http_bridge::secret_file::{SecretAccess, check_secret_file};
use varlink_http_bridge::tls;

#[cfg(feature = "tls-rustls")]
mod rustls;
#[cfg(feature = "tls-rustls")]
use self::rustls as imp;

#[cfg(feature = "tls-openssl")]
mod openssl;
#[cfg(feature = "tls-openssl")]
use self::openssl as imp;

/// Ten years. A self-signed certificate has no revocation story.
const VALIDITY_DAYS: u32 = 3650;

/// The key algorithm of a generated certificate.
#[derive(Debug, Clone, Copy)]
enum KeyAlgorithm {
    /// ML-DSA-87, the certificate signed with ML-DSA-87 as well.
    #[cfg(ml_dsa)]
    MlDsa87,
    /// ECDSA on P-384, the certificate signed with SHA-384.
    P384,
}

impl KeyAlgorithm {
    /// The algorithms to generate certificates for, in the order their pins
    /// are printed.
    const GENERATED: &[Self] = &[
        #[cfg(ml_dsa)]
        Self::MlDsa87,
        Self::P384,
    ];

    /// Returns the certificate and key files of this algorithm in `dir`.
    fn paths(self, dir: &Path) -> tls::ServerCert {
        let (cert, key) = match self {
            #[cfg(ml_dsa)]
            Self::MlDsa87 => ("server-cert-mldsa87.pem", "server-key-mldsa87.pem"),
            Self::P384 => ("server-cert-p384.pem", "server-key-p384.pem"),
        };
        tls::ServerCert {
            cert: dir.join(cert),
            key: dir.join(key),
        }
    }
}

/// The name of the algorithm, as printed.
impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            #[cfg(ml_dsa)]
            Self::MlDsa87 => "ML-DSA-87",
            Self::P384 => "P-384",
        })
    }
}

/// Names this host is likely to be reached by.
///
/// Deliberately a short static list rather than anything clever.
/// Users should rather pin the pub key (curl's `--pinnedpubkey`)
/// for server verification in the auto-generated cert flow.
fn default_sans() -> Vec<String> {
    let mut sans = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let uname = rustix::system::uname();
    if let Ok(host) = uname.nodename().to_str()
        && !host.is_empty()
        && host != "localhost"
    {
        sans.push(host.to_string());
        if !host.contains('.') {
            sans.push(format!("{host}.local"));
        }
    }
    sans
}

pub(crate) fn state_dir() -> anyhow::Result<PathBuf> {
    if let Some(d) = std::env::var_os("STATE_DIRECTORY") {
        return Ok(PathBuf::from(d));
    }
    if let Some(d) = std::env::var_os("XDG_STATE_HOME") {
        return Ok(PathBuf::from(d).join("varlink-httpd"));
    }
    let home = std::env::var_os("HOME")
        .context("none of STATE_DIRECTORY, XDG_STATE_HOME or HOME is set")?;
    Ok(PathBuf::from(home).join(".local/state/varlink-httpd"))
}

/// Write `contents` to `path` atomically with `mode`.
fn write_private(path: &Path, contents: &[u8], mode: u32) -> anyhow::Result<()> {
    use std::io::Write as _;

    let dir = path.parent().context("path has no parent directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("creating tempfile in {}", dir.display()))?;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting mode {mode:o} on tempfile for {}", path.display()))?;
    tmp.write_all(contents)
        .with_context(|| format!("writing {}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("syncing {}", path.display()))?;
    tmp.persist(path)
        .with_context(|| format!("renaming tempfile to {}", path.display()))?;
    Ok(())
}

/// Loads the self-signed certificates persisted in `dir`, generating any
/// that are absent, and prints their pins.
pub(crate) fn load_or_generate(dir: &Path) -> anyhow::Result<Vec<tls::ServerCert>> {
    #[cfg(not(ml_dsa))]
    eprintln!(
        "TLS: built without ML-DSA (OpenSSL older than 3.5 at build time), \
         serving the P-384 certificate only"
    );
    let mut certs = Vec::with_capacity(KeyAlgorithm::GENERATED.len());
    for &algorithm in KeyAlgorithm::GENERATED {
        let context = || format!("setting up the self-signed {algorithm} certificate");
        let pair = load_or_generate_pair(dir, algorithm).with_context(context)?;
        eprintln!("{}", pin_line(algorithm, &pair.cert).with_context(context)?);
        certs.push(pair);
    }
    Ok(certs)
}

/// Loads the persisted certificate and key of `algorithm` from `dir`, or
/// generates them if both are absent.
fn load_or_generate_pair(dir: &Path, algorithm: KeyAlgorithm) -> anyhow::Result<tls::ServerCert> {
    let pair = algorithm.paths(dir);
    let (cert_path, key_path) = (&pair.cert, &pair.key);

    match (cert_path.exists(), key_path.exists()) {
        (true, true) => {
            check_secret_file(key_path, SecretAccess::OwnerOnly)?;
            return Ok(pair);
        }
        (false, false) => {}
        // Regenerating would silently invalidate every client pin, so leave
        // a half-written pair to the operator.
        _ => bail!(
            "incomplete generated TLS material in {}: expected both {} and {}",
            dir.display(),
            cert_path.display(),
            key_path.display()
        ),
    }

    let sans = default_sans();
    let (cert, key) = imp::generate_self_signed(algorithm, &sans)?;

    write_private(key_path, &key, 0o600)?;
    write_private(cert_path, &cert, 0o644)?;

    eprintln!(
        "TLS: generated self-signed certificate {} (SAN: {})",
        cert_path.display(),
        sans.join(", ")
    );
    Ok(pair)
}

/// Returns the line announcing the pin of the `algorithm` certificate at
/// `cert_path`: what `varlinkctl-http` records in `known-hosts`, and what
/// curl takes via `--pinnedpubkey`.
fn pin_line(algorithm: KeyAlgorithm, cert_path: &Path) -> anyhow::Result<String> {
    let pem =
        std::fs::read(cert_path).with_context(|| format!("reading {}", cert_path.display()))?;
    let certs = tls::Certificate::from_pem_bundle(&pem)
        .with_context(|| format!("parsing {}", cert_path.display()))?;
    let cert = certs
        .first()
        .with_context(|| format!("no PEM certificate found in {}", cert_path.display()))?;
    let pin = cert.public_key_pin()?;
    Ok(format!(
        "TLS: using self-signed {algorithm} certificate, pin clients to sha256//{pin}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "tls-openssl")]
    use ::openssl::x509::X509;
    use x509_cert::der::oid::ObjectIdentifier;
    use x509_cert::der::oid::db::{rfc5280, rfc5912};
    use x509_cert::ext::pkix;

    fn tmpdir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    /// Returns the certificate in the PEM file `path`.
    fn read_cert(path: &Path) -> x509_cert::Certificate {
        use x509_cert::der::Decode;

        let pem = std::fs::read_to_string(path).unwrap();
        let base64: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let der = data_encoding::BASE64.decode(base64.as_bytes()).unwrap();
        x509_cert::Certificate::from_der(&der).unwrap()
    }

    #[cfg(feature = "tls-openssl")]
    fn pin_of_cert(cert: &X509) -> String {
        tls::Certificate::from_pem_bundle(&cert.to_pem().unwrap()).unwrap()[0]
            .public_key_pin()
            .unwrap()
    }

    #[cfg(feature = "tls-openssl")]
    /// Returns the certificate `acceptor` shows a client offering the
    /// signature algorithms `sigalgs`, or OpenSSL's default ones.
    async fn served_certificate(acceptor: &tls::Acceptor, sigalgs: Option<&str>) -> X509 {
        use ::openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
        use std::io::Read as _;

        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        theirs.set_nonblocking(true).unwrap();
        let theirs = tokio::net::UnixStream::from_std(theirs).unwrap();
        let acceptor = acceptor.clone();
        let server = tokio::spawn(async move { acceptor.accept(None, theirs).await.map(drop) });

        let sigalgs = sigalgs.map(String::from);
        let cert = tokio::task::spawn_blocking(move || {
            let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
            connector.set_verify(SslVerifyMode::NONE);
            if let Some(sigalgs) = &sigalgs {
                connector.set_sigalgs_list(sigalgs).unwrap();
            }
            let mut tls = connector
                .build()
                .configure()
                .unwrap()
                .verify_hostname(false)
                .connect("localhost", ours)
                .unwrap_or_else(|e| panic!("handshake offering {sigalgs:?} failed: {e}"));
            let cert = tls
                .ssl()
                .peer_certificate()
                .expect("the server presented no certificate");
            // read until the server hangs up, so it can send its session
            // tickets to an open socket
            let _ = tls.read(&mut [0u8; 1]);
            cert
        })
        .await
        .unwrap();
        server
            .await
            .unwrap()
            .unwrap_or_else(|e| panic!("server side of the handshake failed: {e:#}"));
        cert
    }

    #[test]
    fn generates_a_usable_set_on_first_run() {
        let dir = tmpdir();
        let certs = load_or_generate(dir.path()).unwrap();
        let expected: Vec<_> = KeyAlgorithm::GENERATED
            .iter()
            .map(|algorithm| algorithm.paths(dir.path()))
            .collect();
        assert_eq!(certs, expected);
        for pair in &certs {
            assert!(pair.cert.exists() && pair.key.exists(), "{pair:?}");
        }

        // the set must actually load as a TLS server identity
        crate::load_tls_config(&certs, None, false)
            .expect("generated material must build an acceptor");
    }

    #[test]
    fn first_run_writes_the_expected_files() {
        let dir = tmpdir();
        load_or_generate(dir.path()).unwrap();
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                #[cfg(ml_dsa)]
                "server-cert-mldsa87.pem",
                "server-cert-p384.pem",
                #[cfg(ml_dsa)]
                "server-key-mldsa87.pem",
                "server-key-p384.pem",
            ]
        );
    }

    #[cfg(feature = "tls-openssl")]
    /// Returns the pin in `line`, which must be the one printed for `label`.
    fn printed_pin(line: &str, label: &str) -> String {
        let prefix = format!("TLS: using self-signed {label} certificate, pin clients to sha256//");
        line.strip_prefix(&prefix)
            .unwrap_or_else(|| panic!("expected the {label} pin, got: {line}"))
            .to_string()
    }

    #[cfg(feature = "tls-openssl")]
    #[tokio::test]
    async fn clients_are_shown_the_certificate_whose_pin_is_printed_for_them() {
        let dir = tmpdir();
        let certs = load_or_generate(dir.path()).unwrap();
        #[cfg(ossl350)]
        assert_eq!(
            certs,
            [
                KeyAlgorithm::MlDsa87.paths(dir.path()),
                KeyAlgorithm::P384.paths(dir.path()),
            ],
            "ML-DSA-87 must come first"
        );
        let acceptor = crate::load_tls_config(&certs, None, false)
            .unwrap()
            .acceptor;

        for (sigalgs, algorithm, label) in [
            #[cfg(ossl350)]
            (None, KeyAlgorithm::MlDsa87, "ML-DSA-87"),
            #[cfg(not(ossl350))]
            (None, KeyAlgorithm::P384, "P-384"),
            (
                Some("ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512"),
                KeyAlgorithm::P384,
                "P-384",
            ),
        ] {
            let line = pin_line(algorithm, &algorithm.paths(dir.path()).cert).unwrap();
            let shown = pin_of_cert(&served_certificate(&acceptor, sigalgs).await);
            assert_eq!(
                shown,
                printed_pin(&line, label),
                "a client offering {sigalgs:?} is shown another key than printed for it: {line}"
            );
        }
    }

    #[cfg(ml_dsa)]
    #[tokio::test]
    async fn our_client_is_shown_the_mldsa87_certificate() {
        // with the client of whatever TLS library we are built with, so
        // this is what covers ML-DSA without openssl
        use std::sync::{Arc, Mutex};

        let dir = tmpdir();
        let certs = load_or_generate(dir.path()).unwrap();
        let acceptor = crate::load_tls_config(&certs, None, false)
            .unwrap()
            .acceptor;
        let (ours, theirs) = tokio::net::UnixStream::pair().unwrap();
        let server = tokio::spawn(async move { acceptor.accept(None, theirs).await.map(drop) });

        let shown = Arc::new(Mutex::new(None));
        let verify: tls::Verify = {
            let shown = Arc::clone(&shown);
            Arc::new(move |cert, _| {
                *shown.lock().unwrap() = Some(cert.public_key_pin().unwrap());
                true
            })
        };
        let connector = tls::Connector::new(&tls::Roots::System, None, Some(verify)).unwrap();
        // kept open until the server is done, it may still send tickets
        let _stream = connector.connect("localhost", true, ours).await.unwrap();
        server.await.unwrap().unwrap();

        let mldsa87 = KeyAlgorithm::MlDsa87;
        let line = pin_line(mldsa87, &mldsa87.paths(dir.path()).cert).unwrap();
        let shown = shown.lock().unwrap().clone().unwrap();
        assert!(
            line.ends_with(&format!("sha256//{shown}")),
            "shown {shown}, but printed: {line}"
        );
    }

    #[cfg(ml_dsa)]
    #[test]
    fn mldsa87_key_and_pure_mldsa87_signature() {
        const ID_ML_DSA_87: ObjectIdentifier =
            ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

        let dir = tmpdir();
        let pair = load_or_generate_pair(dir.path(), KeyAlgorithm::MlDsa87).unwrap();
        let cert = read_cert(&pair.cert);

        assert_eq!(
            cert.tbs_certificate.subject_public_key_info.algorithm.oid,
            ID_ML_DSA_87,
            "key of {}",
            pair.cert.display()
        );
        assert_eq!(
            cert.signature_algorithm.oid,
            ID_ML_DSA_87,
            "signature algorithm of {}",
            pair.cert.display()
        );
    }

    #[cfg(ossl350)]
    #[test]
    fn mldsa87_certificate_is_signed_with_its_own_key() {
        let dir = tmpdir();
        let pair = load_or_generate_pair(dir.path(), KeyAlgorithm::MlDsa87).unwrap();
        let cert = X509::from_pem(&std::fs::read(&pair.cert).unwrap()).unwrap();

        assert!(
            cert.verify(&cert.public_key().unwrap()).unwrap(),
            "self-signature of {}",
            pair.cert.display()
        );
    }

    #[test]
    fn ignores_the_files_of_the_former_p256_certificate() {
        let dir = tmpdir();
        let old_cert = dir.path().join("server-cert.pem");
        let old_key = dir.path().join("server-key.pem");
        // reading either of them would fail
        std::fs::write(&old_cert, "not a certificate").unwrap();
        std::fs::write(&old_key, "not a key").unwrap();
        std::fs::set_permissions(&old_key, std::fs::Permissions::from_mode(0o644)).unwrap();

        let certs = load_or_generate(dir.path()).expect("loading failed next to the old files");
        for pair in &certs {
            assert!(
                pair.cert != old_cert && pair.key != old_key,
                "an old file is among the served ones: {pair:?}"
            );
        }
        assert_eq!(
            std::fs::read(&old_cert).unwrap(),
            b"not a certificate",
            "the old certificate file was changed"
        );
        assert_eq!(
            std::fs::read(&old_key).unwrap(),
            b"not a key",
            "the old key file was changed"
        );
    }

    #[cfg(not(ml_dsa))]
    #[test]
    fn ignores_the_files_of_an_mldsa87_certificate() {
        let dir = tmpdir();
        let cert = dir.path().join("server-cert-mldsa87.pem");
        let key = dir.path().join("server-key-mldsa87.pem");
        // reading either of them would fail
        std::fs::write(&cert, "not a certificate").unwrap();
        std::fs::write(&key, "not a key").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();

        let certs = load_or_generate(dir.path()).expect("loading failed next to the ML-DSA files");
        assert_eq!(
            certs,
            [KeyAlgorithm::P384.paths(dir.path())],
            "served certificates"
        );
        assert_eq!(
            std::fs::read(&cert).unwrap(),
            b"not a certificate",
            "the ML-DSA certificate file was changed"
        );
        assert_eq!(
            std::fs::read(&key).unwrap(),
            b"not a key",
            "the ML-DSA key file was changed"
        );
    }

    #[test]
    fn p384_key_and_sha384_signature() {
        let dir = tmpdir();
        let pair = load_or_generate_pair(dir.path(), KeyAlgorithm::P384).unwrap();
        let cert = read_cert(&pair.cert);

        let key = &cert.tbs_certificate.subject_public_key_info.algorithm;
        let curve = key
            .parameters
            .as_ref()
            .and_then(|curve| curve.decode_as::<ObjectIdentifier>().ok());
        assert_eq!(
            curve,
            Some(rfc5912::SECP_384_R_1),
            "curve of {}",
            pair.cert.display()
        );
        assert_eq!(
            cert.signature_algorithm.oid,
            rfc5912::ECDSA_WITH_SHA_384,
            "signature algorithm of {}",
            pair.cert.display()
        );
    }

    #[test]
    fn certs_are_for_signing_server_handshakes_only() {
        let dir = tmpdir();
        for pair in load_or_generate(dir.path()).unwrap() {
            let cert = read_cert(&pair.cert).tbs_certificate;
            let (critical, key_usage) = cert
                .get::<pkix::KeyUsage>()
                .unwrap()
                .expect("cert must carry a key usage");
            assert!(critical, "key usage of {} is critical", pair.cert.display());
            assert_eq!(
                key_usage.0,
                pkix::KeyUsages::DigitalSignature,
                "key usage of {}",
                pair.cert.display()
            );
            let (_, extended) = cert
                .get::<pkix::ExtendedKeyUsage>()
                .unwrap()
                .expect("cert must carry an extended key usage");
            assert_eq!(
                extended.0,
                [rfc5280::ID_KP_SERVER_AUTH],
                "extended key usage of {}",
                pair.cert.display()
            );
        }
    }

    #[test]
    fn certs_are_no_ca() {
        let dir = tmpdir();
        for pair in load_or_generate(dir.path()).unwrap() {
            let cert = read_cert(&pair.cert).tbs_certificate;
            // a client that uses rustls refuses a CA as the certificate of a
            // server
            let is_ca = cert
                .get::<pkix::BasicConstraints>()
                .unwrap()
                .is_some_and(|(_, constraints)| constraints.ca);
            assert!(!is_ca, "{} is a CA", pair.cert.display());
        }
    }

    #[test]
    fn key_is_written_0600_and_cert_world_readable() {
        let dir = tmpdir();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        for pair in load_or_generate(dir.path()).unwrap() {
            assert_eq!(mode(&pair.key), 0o600, "{}", pair.key.display());
            assert_eq!(mode(&pair.cert), 0o644, "{}", pair.cert.display());
        }
    }

    #[test]
    fn second_run_reuses_the_same_keys_so_pins_survive() {
        let dir = tmpdir();
        let pin = |pair: &tls::ServerCert| {
            let pem = std::fs::read(&pair.cert).unwrap();
            tls::Certificate::from_pem_bundle(&pem).unwrap()[0]
                .public_key_pin()
                .unwrap()
        };
        let pins_a: Vec<_> = load_or_generate(dir.path())
            .unwrap()
            .iter()
            .map(pin)
            .collect();
        let pins_b: Vec<_> = load_or_generate(dir.path())
            .unwrap()
            .iter()
            .map(pin)
            .collect();

        assert_eq!(
            pins_a, pins_b,
            "regeneration must not invalidate client pins"
        );
    }

    #[test]
    fn refuses_a_half_written_pair() {
        for &algorithm in KeyAlgorithm::GENERATED {
            for remove_key in [true, false] {
                let dir = tmpdir();
                load_or_generate(dir.path()).unwrap();
                let pair = algorithm.paths(dir.path());
                let (removed, surviving) = if remove_key {
                    (&pair.key, &pair.cert)
                } else {
                    (&pair.cert, &pair.key)
                };
                std::fs::remove_file(removed).unwrap();

                let err = load_or_generate(dir.path()).unwrap_err();
                assert!(
                    format!("{err:#}").contains("incomplete"),
                    "expected an incomplete-material error without {}, got: {err:#}",
                    removed.display()
                );
                assert!(
                    surviving.exists(),
                    "the surviving half {} must be left alone",
                    surviving.display()
                );
            }
        }
    }

    #[test]
    fn refuses_a_world_readable_key() {
        for &algorithm in KeyAlgorithm::GENERATED {
            let dir = tmpdir();
            load_or_generate(dir.path()).unwrap();
            let key = algorithm.paths(dir.path()).key;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();

            let err = load_or_generate(dir.path()).unwrap_err();
            assert!(
                format!("{err:#}").contains("0644"),
                "expected a permissions error naming the mode of {}, got: {err:#}",
                key.display()
            );
        }
    }

    #[test]
    fn certs_carry_the_loopback_sans() {
        let dir = tmpdir();
        for pair in load_or_generate(dir.path()).unwrap() {
            let cert = read_cert(&pair.cert).tbs_certificate;
            let (_, san) = cert
                .get::<pkix::SubjectAltName>()
                .unwrap()
                .expect("cert must carry SANs");
            let dns: Vec<&str> = san
                .0
                .iter()
                .filter_map(|name| match name {
                    pkix::name::GeneralName::DnsName(dns) => Some(dns.as_str()),
                    _ => None,
                })
                .collect();
            assert!(
                dns.contains(&"localhost"),
                "got DNS SANs {dns:?} in {}",
                pair.cert.display()
            );
            assert!(
                san.0
                    .iter()
                    .any(|name| matches!(name, pkix::name::GeneralName::IpAddress(_))),
                "loopback IP SANs must be present in {}",
                pair.cert.display()
            );
        }
    }
}
