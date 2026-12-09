// SPDX-License-Identifier: LGPL-2.1-or-later

//! The error a [`Client`](crate::Client) fails with.

use std::fmt;

use tokio_tungstenite::tungstenite;

#[derive(Debug)]
enum Kind {
    Config,
    Connect,
    Status(u16),
    Other,
}

/// An error about a configuration that cannot work, see
/// [`Error::is_config`].
#[derive(Debug)]
pub(crate) struct Misconfigured(pub(crate) String);

impl fmt::Display for Misconfigured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Misconfigured {}

/// The context of an error that kept us from reaching the server, see
/// [`Error::is_connect`].
#[derive(Debug)]
pub(crate) struct NotReached(pub(crate) String);

impl fmt::Display for NotReached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a [`Client`](crate::Client) could not be built or could not connect.
///
/// Ask it what happened with the methods below. `{}` prints what failed
/// and [`source`](std::error::Error::source) leads to the reasons for it;
/// `{:#}` prints all of them in one line.
#[derive(Debug)]
pub struct Error {
    kind: Kind,
    inner: anyhow::Error,
}

impl Error {
    pub(crate) fn config(inner: anyhow::Error) -> Self {
        Self {
            kind: Kind::Config,
            inner,
        }
    }

    pub(crate) fn connect(inner: anyhow::Error) -> Self {
        let kind = if let Some(status) = http_status(&inner) {
            Kind::Status(status)
        } else if inner.is::<NotReached>() {
            Kind::Connect
        } else if inner.is::<Misconfigured>() {
            Kind::Config
        } else {
            Kind::Other
        };
        Self { kind, inner }
    }

    /// Returns whether the configuration or the URL cannot be used, so a
    /// later try fails the same way. A file that is only read while
    /// connecting, like a key or a CA, is not covered.
    #[must_use]
    pub fn is_config(&self) -> bool {
        matches!(self.kind, Kind::Config)
    }

    /// Returns whether the server was not reached: its name did not
    /// resolve or the TCP or vsock connection was not established. A later
    /// try may work.
    #[must_use]
    pub fn is_connect(&self) -> bool {
        matches!(self.kind, Kind::Connect)
    }

    /// Returns the HTTP status if the server answered the WebSocket
    /// upgrade with an error.
    #[must_use]
    pub fn http_status(&self) -> Option<u16> {
        match self.kind {
            Kind::Status(status) => Some(status),
            _ => None,
        }
    }

    /// Returns whether the server refused the credential, or the lack of
    /// one, with a 401 or a 403.
    #[must_use]
    pub fn is_rejected(&self) -> bool {
        matches!(self.kind, Kind::Status(401 | 403))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // anyhow prints the whole chain for {:#} and only the top without
        fmt::Display::fmt(&self.inner, f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.inner.source()
    }
}

/// Returns the status of the HTTP error reply that `err` is about, if any.
pub(crate) fn http_status(err: &anyhow::Error) -> Option<u16> {
    match err.downcast_ref::<tungstenite::Error>() {
        Some(tungstenite::Error::Http(response)) => Some(response.status().as_u16()),
        _ => None,
    }
}
