// SPDX-License-Identifier: LGPL-2.1-or-later

//! The URLs that reach a varlink-httpd or a varlink-relayd.

use std::fmt;
use std::ops::Deref;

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

/// Why a string is not a [`Url`].
#[derive(Debug)]
#[non_exhaustive]
pub enum UrlError {
    /// Not a URL at all, the source says why.
    Invalid(http::Error),
    /// There is no `scheme://`.
    NoScheme,
    /// The scheme, in lower case, is not one we speak.
    UnsupportedScheme(String),
    /// There is no host, or no CID for vsock.
    NoHost,
    /// There is a `user@` or `user:password@` in front of the host.
    HasCredentials,
    /// The TCP port is not a number or does not fit.
    InvalidPort,
    /// The CID or the port of a vsock URL is not a number or does not fit.
    InvalidVsockAddr,
}

// the messages do not repeat the URL: it may hold a password
impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(_) => f.write_str("invalid URL"),
            Self::NoScheme => f.write_str("URL has no scheme"),
            Self::UnsupportedScheme(scheme) => write!(f, "unsupported URL scheme {scheme}"),
            Self::NoHost => f.write_str("URL has no host"),
            Self::HasCredentials => f.write_str("URL must not contain credentials"),
            Self::InvalidPort => f.write_str("invalid port in URL"),
            Self::InvalidVsockAddr => f.write_str("invalid vsock CID or port in URL"),
        }
    }
}

impl std::error::Error for UrlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(err) => Some(err),
            _ => None,
        }
    }
}

impl std::str::FromStr for Url {
    type Err = UrlError;

    fn from_str(s: &str) -> Result<Self, UrlError> {
        let uri: http::Uri = s
            .parse()
            .map_err(|e| UrlError::Invalid(http::Error::from(e)))?;
        // case-insensitive: https://www.rfc-editor.org/rfc/rfc3986#section-3.1
        let scheme = uri
            .scheme_str()
            .ok_or(UrlError::NoScheme)?
            .to_ascii_lowercase();
        if !SCHEMES.contains(&scheme.as_str()) {
            return Err(UrlError::UnsupportedScheme(scheme));
        }
        let authority = uri.authority().ok_or(UrlError::NoHost)?;
        if authority.as_str().contains('@') {
            return Err(UrlError::HasCredentials);
        }
        if authority.host().is_empty() {
            return Err(UrlError::NoHost);
        }
        let vsock_addr = if scheme.starts_with("vsock") {
            let addr = crate::parse_vsock_cid_port(authority.as_str())
                .map_err(|_| UrlError::InvalidVsockAddr)?;
            Some(addr)
        } else {
            // Uri::port_u16() is None both without a port and with one
            // that is not a u16
            let has_port = authority.as_str().len() > authority.host().len();
            if has_port && authority.port_u16().is_none() {
                return Err(UrlError::InvalidPort);
            }
            None
        };
        // Uri only lower-cases http and https itself
        let mut parts = uri.into_parts();
        let scheme = scheme
            .parse()
            .map_err(|e: http::uri::InvalidUri| UrlError::Invalid(e.into()))?;
        parts.scheme = Some(scheme);
        let uri = http::Uri::from_parts(parts).map_err(|e| UrlError::Invalid(e.into()))?;
        Ok(Self { uri, vsock_addr })
    }
}

impl TryFrom<&str> for Url {
    type Error = UrlError;

    fn try_from(s: &str) -> Result<Self, UrlError> {
        s.parse()
    }
}

impl TryFrom<&String> for Url {
    type Error = UrlError;

    fn try_from(s: &String) -> Result<Self, UrlError> {
        s.parse()
    }
}

impl From<&Url> for Url {
    fn from(url: &Url) -> Self {
        url.clone()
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
        for (url, msg) in [
            ("", "invalid URL"),
            ("h:1031", "URL has no scheme"),
            ("/path", "URL has no scheme"),
            ("ws://", "invalid URL"),
            ("ftp://h/", "unsupported URL scheme ftp"),
            ("httpx://h/", "unsupported URL scheme httpx"),
            ("vsock:2:1031", "invalid URL"),
            ("ws://h:notaport", "invalid port in URL"),
            ("ws://h:99999", "invalid port in URL"),
            ("ws://h:", "invalid port in URL"),
            ("ws://:80", "URL has no host"),
            ("ws://u@h", "URL must not contain credentials"),
            ("ws://u:p@h:80", "URL must not contain credentials"),
            ("vsock://:1031", "URL has no host"),
            ("vsock://notacid:1031", "invalid vsock CID or port in URL"),
            ("vsock://2:notaport", "invalid vsock CID or port in URL"),
            ("vsock://2:", "invalid vsock CID or port in URL"),
            ("vsock://2:4294967296", "invalid vsock CID or port in URL"),
            ("vsock://u@2:1031", "URL must not contain credentials"),
            // would be host "2001:db8:" on port 1
            ("ws://2001:db8::1", "invalid URL"),
        ] {
            let err = url.parse::<Url>().unwrap_err();
            assert_eq!(err.to_string(), msg, "{url}");
        }
    }

    #[test]
    fn test_parse_error_is_typed() {
        let err = "ws://u:p@h".parse::<Url>().unwrap_err();
        assert!(matches!(err, UrlError::HasCredentials));
        let err = "FTP://h".parse::<Url>().unwrap_err();
        assert!(matches!(err, UrlError::UnsupportedScheme(s) if s == "ftp"));
        // anyhow prints the reason of http below ours
        let err = anyhow::Error::from("".parse::<Url>().unwrap_err());
        assert_eq!(format!("{err:#}"), "invalid URL: empty string");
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
    fn test_conversions() {
        let url: Url = "https://h:1031/p".parse().unwrap();
        assert_eq!(Url::try_from("https://h:1031/p").unwrap(), url);
        assert_eq!(Url::try_from(&"https://h:1031/p".to_string()).unwrap(), url);
        assert_eq!(Url::from(&url), url);
        assert!(Url::try_from("ftp://h/").is_err());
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
