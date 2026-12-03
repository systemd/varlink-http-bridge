// SPDX-License-Identifier: LGPL-2.1-or-later

//! Self-signed server certificate management.
//!
//! TLS is mandatory for TCP listeners, so an operator who provides no
//! `--cert`/`--key` (or no `cert`/`key` credential) still needs
//! one. Rather than refusing to start, the bridge generates long-lived
//! self-signed certificates on first run and persists them alongside
//! their keys, mirroring how `sshd` treats host keys: one with an
//! ML-DSA-87 key if built against OpenSSL 3.5 or newer, and one with a
//! P-384 key for clients without ML-DSA.
//!
//! They chain to nothing, so clients must pin them. The pin covers the
//! public key, not the certificate, so regenerating a certificate from the
//! same key keeps every existing pin valid.

use anyhow::{Context, bail};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
#[cfg(ossl350)]
use openssl::pkey::KeyType;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509, X509NameBuilder};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use varlink_http_bridge::secret_file::{SecretAccess, check_secret_file};
use varlink_http_bridge::tls;

/// Ten years. A self-signed certificate has no revocation story.
const VALIDITY_DAYS: u32 = 3650;

/// The key algorithm of a generated certificate.
#[derive(Debug, Clone, Copy)]
enum KeyAlgorithm {
    /// ML-DSA-87, the certificate signed with ML-DSA-87 as well.
    #[cfg(ossl350)]
    MlDsa87,
    /// ECDSA on P-384, the certificate signed with SHA-384.
    P384,
}

impl KeyAlgorithm {
    /// The algorithms to generate certificates for, in the order their pins
    /// are printed.
    const GENERATED: &[Self] = &[
        #[cfg(ossl350)]
        Self::MlDsa87,
        Self::P384,
    ];

    /// Returns the certificate and key files of this algorithm in `dir`.
    fn paths(self, dir: &Path) -> tls::ServerCert {
        let (cert, key) = match self {
            #[cfg(ossl350)]
            Self::MlDsa87 => ("server-cert-mldsa87.pem", "server-key-mldsa87.pem"),
            Self::P384 => ("server-cert-p384.pem", "server-key-p384.pem"),
        };
        tls::ServerCert {
            cert: dir.join(cert),
            key: dir.join(key),
        }
    }

    /// Generates a new private key of this algorithm.
    fn generate_key(self) -> anyhow::Result<PKey<Private>> {
        match self {
            // rust-openssl generates ML-DSA keys only from a seed
            #[cfg(ossl350)]
            Self::MlDsa87 => {
                let mut seed = [0; 32];
                openssl::rand::rand_bytes(&mut seed).context("generating ML-DSA-87 seed")?;
                PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &seed)
                    .context("generating ML-DSA-87 key, which needs OpenSSL 3.5 or newer")
            }
            // ECDSA rather than Ed25519: the certificate has to be accepted
            // by whatever HTTP client a user reaches for, and ECDSA support
            // is universal where Ed25519 certificate support still is not.
            Self::P384 => {
                let group =
                    EcGroup::from_curve_name(Nid::SECP384R1).context("selecting P-384 curve")?;
                let ec = EcKey::generate(&group).context("generating P-384 key")?;
                PKey::from_ec_key(ec).context("wrapping EC key")
            }
        }
    }

    /// Returns the digest to sign a certificate of this algorithm with.
    fn digest(self) -> MessageDigest {
        match self {
            // Certificates use pure ML-DSA, which takes no digest:
            // https://www.rfc-editor.org/rfc/rfc9881#section-8.3
            #[cfg(ossl350)]
            Self::MlDsa87 => MessageDigest::null(),
            Self::P384 => MessageDigest::sha384(),
        }
    }
}

/// The name of the algorithm, as printed.
impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            #[cfg(ossl350)]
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

fn build_self_signed(
    algorithm: KeyAlgorithm,
    key: &PKey<Private>,
    sans: &[String],
) -> anyhow::Result<X509> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COMMONNAME, "varlink-httpd")?;
    let name = name.build();

    let mut builder = X509::builder()?;
    builder.set_version(2)?; // X.509 v3
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(key)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(VALIDITY_DAYS)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    let mut serial = BigNum::new()?;
    serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
    let serial = serial.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;

    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    // Only digitalSignature: TLS 1.3 needs nothing else, and RFC 9881
    // section 5 forbids the encipherment usages for ML-DSA.
    builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;

    let mut san = SubjectAlternativeName::new();
    for entry in sans {
        if entry.parse::<std::net::IpAddr>().is_ok() {
            san.ip(entry);
        } else {
            san.dns(entry);
        }
    }
    let ctx = builder.x509v3_context(None, None);
    builder.append_extension(san.build(&ctx)?)?;

    builder.sign(key, algorithm.digest())?;
    Ok(builder.build())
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
    #[cfg(not(ossl350))]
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
    let key = algorithm.generate_key()?;
    let cert = build_self_signed(algorithm, &key, &sans)?;

    write_private(
        key_path,
        &key.private_key_to_pem_pkcs8()
            .context("encoding private key")?,
        0o600,
    )?;
    write_private(
        cert_path,
        &cert.to_pem().context("encoding certificate")?,
        0o644,
    )?;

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

    fn tmpdir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn read_cert(path: &Path) -> X509 {
        X509::from_pem(&std::fs::read(path).unwrap()).unwrap()
    }

    fn pin_of_cert(cert: &X509) -> String {
        tls::Certificate::from_pem_bundle(&cert.to_pem().unwrap()).unwrap()[0]
            .public_key_pin()
            .unwrap()
    }

    /// Returns the value of extension `name` in `openssl x509 -text` form.
    fn extension(cert: &X509, name: &str) -> Option<String> {
        // the text form shows whether the extension is critical, which
        // `X509Ref::key_usage` does not
        let text = String::from_utf8(cert.to_text().unwrap()).unwrap();
        let mut lines = text.lines().map(str::trim);
        lines.find(|line| *line == name)?;
        lines.next().map(String::from)
    }

    /// Returns the certificate `acceptor` shows a client offering the
    /// signature algorithms `sigalgs`, or OpenSSL's default ones.
    async fn served_certificate(acceptor: &tls::Acceptor, sigalgs: Option<&str>) -> X509 {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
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
                #[cfg(ossl350)]
                "server-cert-mldsa87.pem",
                "server-cert-p384.pem",
                #[cfg(ossl350)]
                "server-key-mldsa87.pem",
                "server-key-p384.pem",
            ]
        );
    }

    /// Returns the pin in `line`, which must be the one printed for `label`.
    fn printed_pin(line: &str, label: &str) -> String {
        let prefix = format!("TLS: using self-signed {label} certificate, pin clients to sha256//");
        line.strip_prefix(&prefix)
            .unwrap_or_else(|| panic!("expected the {label} pin, got: {line}"))
            .to_string()
    }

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

    #[cfg(ossl350)]
    #[test]
    fn mldsa87_key_and_pure_mldsa87_signature() {
        let dir = tmpdir();
        let pair = load_or_generate_pair(dir.path(), KeyAlgorithm::MlDsa87).unwrap();
        let cert = read_cert(&pair.cert);
        let key = cert.public_key().unwrap();

        assert!(
            key.is_a(KeyType::ML_DSA_87),
            "key of {}",
            pair.cert.display()
        );
        let id_ml_dsa_87 = openssl::asn1::Asn1Object::from_str("2.16.840.1.101.3.4.3.19").unwrap();
        assert_eq!(
            cert.signature_algorithm().object().nid(),
            id_ml_dsa_87.nid(),
            "signature algorithm of {}",
            pair.cert.display()
        );
        assert!(
            cert.verify(&key).unwrap(),
            "self-signature of {}",
            pair.cert.display()
        );
        assert_eq!(
            extension(&cert, "X509v3 Key Usage: critical").as_deref(),
            Some("Digital Signature"),
            "key usage of {}",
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

    #[cfg(not(ossl350))]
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

        let curve = cert
            .public_key()
            .unwrap()
            .ec_key()
            .unwrap()
            .group()
            .curve_name();
        assert_eq!(
            curve,
            Some(Nid::SECP384R1),
            "curve of {}",
            pair.cert.display()
        );
        assert_eq!(
            cert.signature_algorithm().object().nid(),
            Nid::ECDSA_WITH_SHA384,
            "signature algorithm of {}",
            pair.cert.display()
        );
    }

    #[test]
    fn certs_are_for_signing_server_handshakes_only() {
        let dir = tmpdir();
        for pair in load_or_generate(dir.path()).unwrap() {
            let cert = read_cert(&pair.cert);
            assert_eq!(
                extension(&cert, "X509v3 Key Usage: critical").as_deref(),
                Some("Digital Signature"),
                "key usage of {}",
                pair.cert.display()
            );
            assert_eq!(
                extension(&cert, "X509v3 Extended Key Usage:").as_deref(),
                Some("TLS Web Server Authentication"),
                "extended key usage of {}",
                pair.cert.display()
            );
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
            let cert = read_cert(&pair.cert);
            let san = cert.subject_alt_names().expect("cert must carry SANs");
            let dns: Vec<String> = san
                .iter()
                .filter_map(|n| n.dnsname().map(String::from))
                .collect();
            assert!(
                dns.contains(&"localhost".to_string()),
                "got DNS SANs {dns:?} in {}",
                pair.cert.display()
            );
            assert!(
                san.iter().any(|n| n.ipaddress().is_some()),
                "loopback IP SANs must be present in {}",
                pair.cert.display()
            );
        }
    }
}
