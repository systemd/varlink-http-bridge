// SPDX-License-Identifier: LGPL-2.1-or-later

//! Finding the files of the client configuration.

use std::path::PathBuf;

/// Candidate client configuration directories, most specific first:
/// 1. `$XDG_CONFIG_HOME/varlinkctl-http/`
/// 2. `~/.config/varlinkctl-http/`
/// 3. `/etc/varlinkctl-http/`
pub(crate) fn config_dirs() -> Vec<PathBuf> {
    [
        std::env::var_os("XDG_CONFIG_HOME").map(|d| PathBuf::from(d).join("varlinkctl-http")),
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/varlinkctl-http")),
        Some(PathBuf::from("/etc/varlinkctl-http")),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// First [`config_dirs`] entry that exists.
pub(crate) fn config_dir() -> Option<PathBuf> {
    config_dirs().into_iter().find(|d| d.is_dir())
}
