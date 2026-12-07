// SPDX-License-Identifier: LGPL-2.1-or-later

//! Finding the files of the client configuration.

use std::path::{Path, PathBuf};

use varlink_http_core::tls::ClientCert;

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

/// Returns the path of `name` in `dir` if it is there.
fn config_file_in(dir: &Path, name: &str) -> Option<PathBuf> {
    let path = dir.join(name);
    path.exists().then_some(path)
}

/// Returns the first `name` found in `dirs`.
pub(crate) fn find_config_file(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter().find_map(|dir| config_file_in(dir, name))
}

/// Returns the first `name` found in the [`config_dirs`].
pub(crate) fn config_file(name: &str) -> Option<PathBuf> {
    find_config_file(&config_dirs(), name)
}

/// Returns the client certificate of the first directory in `dirs` that
/// has one, with the key from the same directory.
pub(crate) fn find_client_cert(dirs: &[PathBuf]) -> Option<ClientCert> {
    dirs.iter().find_map(|dir| {
        let cert = config_file_in(dir, "client-cert-file")?;
        let key = config_file_in(dir, "client-key-file")?;
        Some(ClientCert { cert, key })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_dirs_with(files: &[&[&str]]) -> (tempfile::TempDir, Vec<PathBuf>) {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = (0..files.len())
            .map(|i| tmp.path().join(i.to_string()))
            .collect::<Vec<_>>();
        for (dir, names) in dirs.iter().zip(files) {
            std::fs::create_dir(dir).unwrap();
            for name in *names {
                std::fs::write(dir.join(name), "").unwrap();
            }
        }
        (tmp, dirs)
    }

    #[test]
    fn test_find_config_file_looks_past_a_dir_without_the_file() {
        let (_tmp, dirs) = config_dirs_with(&[&["known-hosts"], &["server-ca-file"]]);
        assert_eq!(
            find_config_file(&dirs, "server-ca-file"),
            Some(dirs[1].join("server-ca-file"))
        );
        assert_eq!(find_config_file(&dirs, "api-key"), None);
    }

    #[test]
    fn test_find_config_file_prefers_the_earlier_dir() {
        let (_tmp, dirs) = config_dirs_with(&[&["server-ca-file"], &["server-ca-file"]]);
        assert_eq!(
            find_config_file(&dirs, "server-ca-file"),
            Some(dirs[0].join("server-ca-file"))
        );
    }

    #[test]
    fn test_find_client_cert_takes_cert_and_key_from_one_dir() {
        let (_tmp, dirs) = config_dirs_with(&[
            &["client-key-file"],
            &["client-cert-file", "client-key-file"],
        ]);
        let found = find_client_cert(&dirs).unwrap();
        assert_eq!(found.cert, dirs[1].join("client-cert-file"));
        assert_eq!(found.key, dirs[1].join("client-key-file"));
    }
}
