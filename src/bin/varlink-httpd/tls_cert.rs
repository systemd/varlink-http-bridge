// SPDX-License-Identifier: LGPL-2.1-or-later

//! Self-signed server certificate management.
//!
//! TLS is mandatory for TCP listeners, so an operator who provides no
//! `--cert`/`--key` (or no `cert`/`key` credential) still needs
//! one. Rather than refusing to start, the bridge generates a
//! long-lived self-signed certificate on first run and persists it
//! alongside its key, mirroring how `sshd` treats host keys.
//!
//! It chains to nothing, so clients must pin it. The pin covers the public
//! key, not the certificate, so regenerating the certificate from the same
//! key keeps every existing pin valid.

use anyhow::{Context, bail};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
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
    /// ECDSA on P-384, the certificate signed with SHA-384.
    P384,
}

impl KeyAlgorithm {
    /// The algorithms to generate certificates for, in the order their pins
    /// are printed.
    const GENERATED: &[Self] = &[Self::P384];

    /// Returns the certificate and key files of this algorithm in `dir`.
    fn paths(self, dir: &Path) -> tls::ServerCert {
        let (cert, key) = match self {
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
            Self::P384 => MessageDigest::sha384(),
        }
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
    // The key only signs TLS 1.3 handshakes, so no keyEncipherment.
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
    let mut certs = Vec::with_capacity(KeyAlgorithm::GENERATED.len());
    for &algorithm in KeyAlgorithm::GENERATED {
        let pair = load_or_generate_pair(dir, algorithm)?;
        print_pin(&pair.cert)?;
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

/// Announce the pin clients must verify the server against: what
/// `varlinkctl-http` records in `known-hosts`, and what curl takes via
/// `--pinnedpubkey`.
fn print_pin(cert_path: &Path) -> anyhow::Result<()> {
    let pem =
        std::fs::read(cert_path).with_context(|| format!("reading {}", cert_path.display()))?;
    let certs = tls::Certificate::from_pem_bundle(&pem)
        .with_context(|| format!("parsing {}", cert_path.display()))?;
    let cert = certs
        .first()
        .with_context(|| format!("no PEM certificate found in {}", cert_path.display()))?;
    let pin = cert.public_key_pin()?;
    eprintln!("TLS: using self-signed certificate, pin clients to sha256//{pin}");
    Ok(())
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

    /// Returns the value of extension `name` in `openssl x509 -text` form.
    fn extension(cert: &X509, name: &str) -> Option<String> {
        // the text form shows whether the extension is critical, which
        // `X509Ref::key_usage` does not
        let text = String::from_utf8(cert.to_text().unwrap()).unwrap();
        let mut lines = text.lines().map(str::trim);
        lines.find(|line| *line == name)?;
        lines.next().map(String::from)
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
        assert_eq!(names, ["server-cert-p384.pem", "server-key-p384.pem"]);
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
