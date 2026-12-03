// SPDX-License-Identifier: LGPL-2.1-or-later

//! The `--cert`/`--key` flags of the server binaries.

use anyhow::bail;

use crate::tls::ServerCert;

/// Pairs the n-th `--cert` path with the n-th `--key` path.
///
/// # Errors
/// Returns an error naming the flags left without a partner.
pub fn pair(certs: Vec<String>, keys: Vec<String>) -> anyhow::Result<Vec<ServerCert>> {
    if certs.len() != keys.len() {
        let (flag, unpaired, missing) = if certs.len() > keys.len() {
            ("--cert", &certs[keys.len()..], "--key")
        } else {
            ("--key", &keys[certs.len()..], "--cert")
        };
        let unpaired: Vec<String> = unpaired
            .iter()
            .map(|path| format!("{flag}={path}"))
            .collect();
        bail!(
            "--cert and --key must be specified together, the n-th --cert with the n-th --key: \
             no {missing} for {}",
            unpaired.join(", ")
        );
    }
    Ok(certs
        .into_iter()
        .zip(keys)
        .map(|(cert, key)| ServerCert {
            cert: cert.into(),
            key: key.into(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(paths: &[&str]) -> Vec<String> {
        paths.iter().map(ToString::to_string).collect()
    }

    fn pair_err(certs: &[&str], keys: &[&str]) -> String {
        match pair(strings(certs), strings(keys)) {
            Ok(pairs) => panic!("{certs:?} and {keys:?} must be refused, got {pairs:?}"),
            Err(err) => format!("{err:#}"),
        }
    }

    #[test]
    fn pairs_in_the_order_given() {
        let pairs = pair(
            strings(&["mldsa.pem", "ecdsa.pem"]),
            strings(&["mldsa.key", "ecdsa.key"]),
        )
        .unwrap();
        assert_eq!(
            pairs,
            [
                ServerCert {
                    cert: "mldsa.pem".into(),
                    key: "mldsa.key".into(),
                },
                ServerCert {
                    cert: "ecdsa.pem".into(),
                    key: "ecdsa.key".into(),
                },
            ]
        );
    }

    #[test]
    fn no_flags_are_no_pairs() {
        assert_eq!(pair(Vec::new(), Vec::new()).unwrap(), []);
    }

    #[test]
    fn names_the_flags_without_a_partner() {
        let together = "--cert and --key must be specified together, \
                        the n-th --cert with the n-th --key";
        for (certs, keys, unpaired) in [
            (&["a.pem"][..], &[][..], "no --key for --cert=a.pem"),
            (&[], &["a.key"], "no --cert for --key=a.key"),
            (
                &["a.pem", "b.pem", "c.pem"],
                &["a.key"],
                "no --key for --cert=b.pem, --cert=c.pem",
            ),
            (&["a.pem"], &["a.key", "b.key"], "no --cert for --key=b.key"),
        ] {
            assert_eq!(pair_err(certs, keys), format!("{together}: {unpaired}"));
        }
    }
}
