// SPDX-License-Identifier: LGPL-2.1-or-later

//! Generates the self-signed certificates with openssl.

use anyhow::Context;

use super::{KeyAlgorithm, VALIDITY_DAYS};

/// Generates a key of `algorithm` and a self-signed certificate for `sans`,
/// returned as `(certificate, key)` in PEM, the key as PKCS#8.
pub(super) fn generate_self_signed(
    algorithm: KeyAlgorithm,
    sans: &[String],
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    use openssl::asn1::Asn1Time;
    use openssl::bn::{BigNum, MsbOption};
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    };
    use openssl::x509::{X509, X509NameBuilder};

    let (key, digest) = match algorithm {
        // rust-openssl generates ML-DSA keys only from a seed
        #[cfg(ossl350)]
        KeyAlgorithm::MlDsa87 => {
            let mut seed = [0; 32];
            openssl::rand::rand_bytes(&mut seed).context("generating ML-DSA-87 seed")?;
            let key =
                PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_87, None, &seed)
                    .context("generating ML-DSA-87 key, which needs OpenSSL 3.5 or newer")?;
            // Certificates use pure ML-DSA, which takes no digest:
            // https://www.rfc-editor.org/rfc/rfc9881#section-8.3
            (key, MessageDigest::null())
        }
        // ECDSA rather than Ed25519: the certificate has to be accepted
        // by whatever HTTP client a user reaches for, and ECDSA support
        // is universal where Ed25519 certificate support still is not.
        KeyAlgorithm::P384 => {
            let group =
                EcGroup::from_curve_name(Nid::SECP384R1).context("selecting P-384 curve")?;
            let ec = EcKey::generate(&group).context("generating P-384 key")?;
            let key = PKey::from_ec_key(ec).context("wrapping EC key")?;
            (key, MessageDigest::sha384())
        }
    };

    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COMMONNAME, "varlink-httpd")?;
    let name = name.build();

    let mut builder = X509::builder()?;
    builder.set_version(2)?; // X.509 v3
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&key)?;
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

    builder.sign(&key, digest)?;
    Ok((
        builder.build().to_pem().context("encoding certificate")?,
        key.private_key_to_pem_pkcs8()
            .context("encoding private key")?,
    ))
}
