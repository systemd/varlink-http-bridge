// SPDX-License-Identifier: LGPL-2.1-or-later

//! Fetch and validate SSH `authorized_keys` from a remote source, and parse
//! SSH private keys in the OpenSSH format or as PKCS#8.
//!
//! Shared by `varlink-httpd import-ssh` and `varlink-http-client` so the
//! `gh:<user>` / `https://` resolution and key parsing and validation live
//! in one place instead of being duplicated per consumer.

use anyhow::{Context, bail};
use std::io::Write as _;

mod key;

#[cfg(not(any(feature = "native-tls", feature = "rustls")))]
compile_error!("enable one of the features `native-tls` or `rustls`");

pub use key::parse_private_key;
pub use ssh_key;

/// A validated set of authorized keys.
pub struct AuthorizedKeys {
    /// The raw response text, exactly as fetched, suitable to persist verbatim.
    pub text: String,
    /// The parsed public keys (guaranteed non-empty when returned from [`fetch`]).
    pub keys: Vec<ssh_key::PublicKey>,
}

/// Resolve a key `source` to an `https://` URL.
///
/// Accepts `gh:<user>` (that user's published GitHub keys) or a literal
/// `https://` URL. Other schemes (including plain `http://`) are rejected:
/// the fetched keys are trusted verbatim, so the transport must be
/// authenticated.
///
/// # Errors
/// Fails if `source` is neither `gh:<user>` nor an `https://` URL.
pub fn resolve_key_url(source: &str) -> anyhow::Result<String> {
    if let Some(user) = source.strip_prefix("gh:") {
        Ok(format!("https://github.com/{user}.keys"))
    } else if source.starts_with("https://") {
        Ok(source.to_string())
    } else {
        bail!("unsupported source: {source} (use `gh:<user>` or an `https://` URL)")
    }
}

/// Fetch authorized keys from `source`, validate them, and return the raw
/// text together with the parsed keys.
///
/// # Errors
/// Fails if the source is unsupported, the HTTP request fails, or the
/// response contains no valid SSH public keys (e.g. an HTML error page
/// from a mistyped URL).
pub fn fetch(source: &str) -> anyhow::Result<AuthorizedKeys> {
    fetch_url(&resolve_key_url(source)?)
}

/// Fetches and validates the authorized keys at `url`, which has to be
/// `https://` on every hop; a redirect to `http://` is refused.
fn fetch_url(url: &str) -> anyhow::Result<AuthorizedKeys> {
    #[cfg(feature = "rustls")]
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        // the system CA store rather than the bundled Mozilla roots
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    #[cfg(not(feature = "rustls"))]
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::NativeTls)
        .build();
    // resolve_key_url checks the scheme of the source only; a redirect
    // to http:// would still fetch the keys in the clear
    let agent = ureq::config::Config::builder()
        .tls_config(tls)
        .https_only(true)
        .build()
        .new_agent();
    fetch_with(&agent, url)
}

/// Fetches and validates the authorized keys at `url` with `agent`.
fn fetch_with(agent: &ureq::Agent, url: &str) -> anyhow::Result<AuthorizedKeys> {
    let text = agent
        .get(url)
        .call()
        .with_context(|| format!("failed to fetch keys from {url}"))?
        .body_mut()
        .with_config()
        // 640KB ought to be enough for anybody (default of 10mb is a bit much)
        .limit(640 * 1024)
        .read_to_string()
        .with_context(|| format!("failed to read response body from {url}"))?;

    let keys = validate(&text)
        .with_context(|| format!("response from {url} contains invalid SSH public keys"))?;
    if keys.is_empty() {
        bail!("no valid SSH public keys found in response from {url}");
    }

    Ok(AuthorizedKeys { text, keys })
}

/// Parse `text` as an `authorized_keys` file and return the public keys.
///
/// # Errors
/// Fails if `text` is not valid `authorized_keys` syntax.
pub fn validate(text: &str) -> anyhow::Result<Vec<ssh_key::PublicKey>> {
    // sshauth parses from a path, so stage the bytes in a tempfile.
    let mut tmp = tempfile::NamedTempFile::new().context("failed to create tempfile")?;
    tmp.write_all(text.as_bytes())
        .context("failed to write tempfile")?;
    sshauth::keyfile::parse_authorized_keys(tmp.path(), false)
        .context("failed to parse authorized keys")
}

/// Checks that the bridge can verify a signature made with `algorithm`.
///
/// # Errors
/// Fails for RSA.
pub fn check_algorithm(algorithm: &ssh_key::Algorithm) -> anyhow::Result<()> {
    if matches!(algorithm, ssh_key::Algorithm::Rsa { .. }) {
        bail!("RSA signing is not supported, use Ed25519 or ECDSA");
    }
    Ok(())
}

/// Parses one `authorized_keys` line of the form `<type> <base64> [comment]`
/// into a key the bridge accepts.
///
/// # Errors
/// Fails if `line` is not such a public key, or [`check_algorithm`] refuses
/// its algorithm.
pub fn parse_authorized_key(line: &str) -> anyhow::Result<ssh_key::PublicKey> {
    let key = ssh_key::PublicKey::from_openssh(line).context("parsing the public key")?;
    check_algorithm(&key.algorithm())?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader};
    use std::net::TcpListener;

    const ED25519_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDZYUGiotDpNU07XsWdzpzhocaq8GrWroAYBBjHkagdm alice@laptop";

    /// Serve one HTTP reply with `status` and `body` and return its URL.
    fn serve_once(status: &'static str, body: &str) -> String {
        let body = body.to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/keys", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while request.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        url
    }

    /// Returns an agent that accepts plain HTTP.
    fn plain_agent() -> ureq::Agent {
        // the local test server speaks plain HTTP, which fetch_url refuses
        ureq::config::Config::builder().build().new_agent()
    }

    #[test]
    fn fetch_url_returns_the_served_keys() {
        let body = format!("{ED25519_KEY}\n");
        let imported = fetch_with(&plain_agent(), &serve_once("200 OK", &body)).unwrap();
        assert_eq!(imported.text, body);
        assert_eq!(imported.keys.len(), 1);
        assert_eq!(imported.keys[0].to_openssh().unwrap(), ED25519_KEY);
    }

    #[test]
    fn fetch_url_rejects_a_reply_without_keys() {
        for (status, body, expected) in [
            (
                "200 OK",
                "<!DOCTYPE html><html>not a key</html>",
                "SSH public keys",
            ),
            ("200 OK", "", "no valid SSH public keys"),
            ("404 Not Found", "Not Found", "failed to fetch keys"),
        ] {
            let Err(err) = fetch_with(&plain_agent(), &serve_once(status, body)) else {
                panic!("{status} {body:?} was accepted");
            };
            assert!(format!("{err:#}").contains(expected), "{err:#}");
        }
    }

    /// Checks that `fetch_url` refuses a plain `http://` URL.
    #[test]
    fn fetch_url_refuses_plain_http() {
        // the agent refuses the scheme before it connects, so nothing
        // listens here; a redirect to http:// runs into the same refusal
        let Err(err) = fetch_url("http://127.0.0.1:1/keys") else {
            panic!("a plain http:// URL was fetched");
        };
        assert!(format!("{err:#}").contains("https only"), "{err:#}");
    }

    const ECDSA_KEY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKV9WmyNnZRSgqMqqjjbvLclThvz2j7eHtY6x7RGTzGaEjMnlbZQRhkKlsC2yGHCFLXyf2vf2Gfb/OU4Ci2Dkzw= carol@laptop";
    const RSA_KEY: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDm7ZpKq1O1aKL3MEKBYzFA/EIWL25EXPP6R/6lG+IVbRUpU8QNFVtTij5lKBmX8V+CMcfyxoWiMFItVEP/hAE3CS7P3Jc/o54qaUOfVLnSC9jaPZ25bXkQjR5I+HKsjKxoT3XZZxmgUYlIAWil0rgjqHzhb/pCFPt5AgTnmPcNRWRTX17Du9rr9i4PD9R9GntSJcheg3KAcqNq24JmV8O40r8PB36FrzAuPuiA7xal0v9aY/YY14Q7P4aNthz7d8NtUEHhl7Olz27hedyZQBxPCxX/sukRgOEwrl9FPL8IjhPBWvLUcT68aHtulC13TLNoQAqrqY8fqE0bUe29xXX/ bob@laptop";

    #[test]
    fn parse_authorized_key_takes_what_the_bridge_can_verify() {
        for line in [ED25519_KEY, ECDSA_KEY] {
            let key = parse_authorized_key(line).unwrap();
            assert_eq!(key.to_openssh().unwrap(), line);
        }
    }

    #[test]
    fn parse_authorized_key_refuses_rsa() {
        let err = parse_authorized_key(RSA_KEY).unwrap_err();
        assert_eq!(
            err.to_string(),
            "RSA signing is not supported, use Ed25519 or ECDSA"
        );
    }

    #[test]
    fn parse_authorized_key_refuses_what_is_no_key() {
        for line in ["", "ssh-ed25519", "ssh-ed25519 not-base64 alice@laptop"] {
            let err = parse_authorized_key(line).unwrap_err();
            assert_eq!(err.to_string(), "parsing the public key", "{line:?}");
        }
    }

    #[test]
    fn resolve_gh_shorthand() {
        assert_eq!(
            resolve_key_url("gh:octocat").unwrap(),
            "https://github.com/octocat.keys"
        );
    }

    #[test]
    fn resolve_https_passthrough() {
        let url = "https://example.com/keys";
        assert_eq!(resolve_key_url(url).unwrap(), url);
    }

    #[test]
    fn resolve_rejects_other_schemes() {
        assert!(resolve_key_url("http://example.com/keys").is_err());
        assert!(resolve_key_url("octocat").is_err());
        assert!(resolve_key_url("ftp://example.com").is_err());
    }

    #[test]
    fn validate_rejects_garbage() {
        assert!(validate("<!DOCTYPE html><html>not a key</html>").is_err());
    }
}
