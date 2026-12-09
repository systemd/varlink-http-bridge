// SPDX-License-Identifier: LGPL-2.1-or-later

//! The URLs that reach a varlink-httpd or a varlink-relayd.

use std::fmt;
use std::ops::Deref;

use anyhow::{Context as _, bail};

const SCHEMES: [&str; 6] = ["http", "https", "ws", "wss", "vsock", "vsock+tls"];

/// A [`http::Uri`] that is known to have a scheme we speak, in lower case,
/// and a host, or a CID for vsock. Get one with `str::parse()`.
///
/// Print it with `{:?}`, which leaves out the query. There is no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Url {
    uri: http::Uri,
    vsock_addr: Option<(u32, u32)>,
}

impl Url {
    /// Returns whether the connection is wrapped in TLS.
    #[must_use]
    pub fn is_tls(&self) -> bool {
        matches!(self.scheme_str(), Some("https" | "wss" | "vsock+tls"))
    }

    /// Returns the CID and the port if the connection goes over vsock, not
    /// TCP. The port is [`crate::DEFAULT_PORT`] if the URL names none.
    #[must_use]
    pub fn vsock_addr(&self) -> Option<(u32, u32)> {
        self.vsock_addr
    }

    /// Returns `ws` or `wss`, the scheme for the WebSocket request on the
    /// connection.
    #[must_use]
    pub fn ws_scheme(&self) -> &'static str {
        if self.is_tls() { "wss" } else { "ws" }
    }

    /// Returns the host, an IPv6 address without its brackets.
    #[must_use]
    pub fn hostname(&self) -> &str {
        let host = self.host().unwrap_or("");
        host.strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
    }
}

impl Deref for Url {
    type Target = http::Uri;

    fn deref(&self) -> &http::Uri {
        &self.uri
    }
}

impl std::str::FromStr for Url {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        // the errors do not repeat the URL: it may hold a password
        let uri: http::Uri = s.parse().context("invalid URL")?;
        // case-insensitive: https://www.rfc-editor.org/rfc/rfc3986#section-3.1
        let scheme = uri
            .scheme_str()
            .context("URL has no scheme")?
            .to_ascii_lowercase();
        if !SCHEMES.contains(&scheme.as_str()) {
            bail!("unsupported URL scheme {scheme}");
        }
        let authority = uri.authority().context("URL has no host")?;
        if authority.as_str().contains('@') {
            bail!("URL must not contain credentials");
        }
        if authority.host().is_empty() {
            bail!("URL has no host");
        }
        let vsock_addr = if scheme.starts_with("vsock") {
            Some(crate::parse_vsock_cid_port(authority.as_str())?)
        } else {
            // Uri::port_u16() is None both without a port and with one
            // that is not a u16
            let has_port = authority.as_str().len() > authority.host().len();
            if has_port && authority.port_u16().is_none() {
                bail!("invalid port in URL");
            }
            None
        };
        // Uri only lower-cases http and https itself
        let mut parts = uri.into_parts();
        parts.scheme = Some(scheme.parse().context("invalid URL")?);
        let uri = http::Uri::from_parts(parts).context("invalid URL")?;
        Ok(Self { uri, vsock_addr })
    }
}

// no Display, so that `{url}` does not compile and a URL in a message
// goes through here: a query may hold a token
impl fmt::Debug for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = self.scheme_str().unwrap_or_default();
        let authority = self.authority().map_or("", |a| a.as_str());
        write!(f, "{scheme}://{authority}{}", self.path())?;
        if self.query().is_some() {
            f.write_str("?[redacted]")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse() {
        for (url, scheme, hostname, port, path) in [
            ("http://Host/Path", "http", "Host", None, "/Path"),
            ("https://h:1031/a?b=c", "https", "h", Some(1031), "/a"),
            ("ws://h", "ws", "h", None, "/"),
            ("wss://[::1]:80/", "wss", "::1", Some(80), "/"),
            ("ws://[::1]", "ws", "::1", None, "/"),
            ("vsock+tls://2", "vsock+tls", "2", None, "/"),
            ("HTTPS://h/", "https", "h", None, "/"),
            ("WsS://h/", "wss", "h", None, "/"),
            ("VSOCK+TLS://2/", "vsock+tls", "2", None, "/"),
        ] {
            let parsed: Url = url.parse().unwrap();
            assert_eq!(
                (
                    parsed.scheme_str(),
                    parsed.hostname(),
                    parsed.port_u16(),
                    parsed.path()
                ),
                (Some(scheme), hostname, port, path),
                "{url}"
            );
        }
    }

    #[test]
    fn test_vsock_addr() {
        for (url, addr) in [
            ("vsock://2", Some((2, crate::DEFAULT_PORT))),
            ("vsock://2/p", Some((2, crate::DEFAULT_PORT))),
            ("vsock://2:1031/p", Some((2, 1031))),
            // a vsock port is a u32
            ("vsock+tls://3:70000/p", Some((3, 70000))),
            ("http://2:1031/", None),
            ("wss://h", None),
        ] {
            let parsed: Url = url.parse().unwrap();
            assert_eq!(parsed.vsock_addr(), addr, "{url}");
        }
    }

    #[test]
    fn test_parse_errors() {
        for url in [
            "",
            "h:1031",
            "/path",
            "ws://",
            "ftp://h/",
            "httpx://h/",
            "vsock:2:1031",
            "ws://h:notaport",
            "ws://h:99999",
            "ws://h:",
            "ws://:80",
            "ws://u@h",
            "ws://u:p@h:80",
            "vsock://:1031",
            "vsock://notacid:1031",
            "vsock://2:notaport",
            "vsock://2:",
            "vsock://2:4294967296",
            "vsock://u@2:1031",
            // would be host "2001:db8:" on port 1
            "ws://2001:db8::1",
        ] {
            assert!(url.parse::<Url>().is_err(), "{url}");
        }
    }

    #[test]
    fn test_debug_leaves_out_the_query() {
        for (url, printed) in [
            ("https://h:1031/ws/x", "https://h:1031/ws/x"),
            ("WSS://[::1]", "wss://[::1]/"),
            ("vsock+tls://3:70000/p", "vsock+tls://3:70000/p"),
            ("https://h/ws/x?token=secret", "https://h/ws/x?[redacted]"),
            ("ws://h?token=secret", "ws://h/?[redacted]"),
        ] {
            let parsed: Url = url.parse().unwrap();
            assert_eq!(format!("{parsed:?}"), printed, "{url}");
        }
    }

    #[test]
    fn test_tls() {
        for (url, tls, ws) in [
            ("http://h", false, "ws"),
            ("https://h", true, "wss"),
            ("ws://h", false, "ws"),
            ("wss://h", true, "wss"),
            ("vsock://2", false, "ws"),
            ("vsock+tls://2", true, "wss"),
            ("VSOCK+TLS://2", true, "wss"),
        ] {
            let parsed: Url = url.parse().unwrap();
            assert_eq!((parsed.is_tls(), parsed.ws_scheme()), (tls, ws), "{url}");
        }
    }
}
