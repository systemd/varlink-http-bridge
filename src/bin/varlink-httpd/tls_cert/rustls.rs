// SPDX-License-Identifier: LGPL-2.1-or-later

//! Generates the self-signed certificates with rcgen.

use anyhow::Context;

use super::{KeyAlgorithm, VALIDITY_DAYS};

/// Generates a key of `algorithm` and a self-signed certificate for `sans`,
/// returned as `(certificate, key)` in PEM, the key as PKCS#8.
pub(super) fn generate_self_signed(
    algorithm: KeyAlgorithm,
    sans: &[String],
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    use rcgen::{DnType, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose};

    let key = match algorithm {
        KeyAlgorithm::MlDsa87 => rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
            .context("generating ML-DSA-87 key")?,
        // ECDSA rather than Ed25519: the certificate has to be accepted
        // by whatever HTTP client a user reaches for, and ECDSA support
        // is universal where Ed25519 certificate support still is not.
        KeyAlgorithm::P384 => rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
            .context("generating P-384 key")?,
    };

    let mut params =
        rcgen::CertificateParams::new(sans.to_vec()).context("setting the certificate names")?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "varlink-httpd");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(i64::from(VALIDITY_DAYS));
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let cert = params.self_signed(&key).context("signing certificate")?;
    Ok((cert.pem().into_bytes(), key.serialize_pem().into_bytes()))
}
