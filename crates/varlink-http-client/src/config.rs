// SPDX-License-Identifier: LGPL-2.1-or-later

//! Finding the files of the client configuration.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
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

/// Returns the path of `name` in `dir` if it is there, a dangling symlink
/// included.
///
/// # Errors
/// Returns an error if it cannot tell whether the file is there.
fn config_file_in(dir: &Path, name: &str) -> Result<Option<PathBuf>> {
    let path = dir.join(name);
    match path.symlink_metadata() {
        Ok(_) => Ok(Some(path)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("checking {}", path.display())),
    }
}

/// Returns the first `name` found in `dirs`.
///
/// # Errors
/// Returns an error if it cannot tell whether a file is there.
pub(crate) fn find_config_file(dirs: &[PathBuf], name: &str) -> Result<Option<PathBuf>> {
    for dir in dirs {
        if let Some(path) = config_file_in(dir, name)? {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// Returns the first `name` found in the [`config_dirs`].
///
/// # Errors
/// Returns an error if it cannot tell whether a file is there.
pub(crate) fn config_file(name: &str) -> Result<Option<PathBuf>> {
    find_config_file(&config_dirs(), name)
}

/// Returns the client certificate of the first directory in `dirs` that
/// has one, with the key from the same directory.
///
/// # Errors
/// Returns an error if a directory has only one of the two, or if it
/// cannot tell whether a file is there.
pub(crate) fn find_client_cert(dirs: &[PathBuf]) -> Result<Option<ClientCert>> {
    for dir in dirs {
        let cert = config_file_in(dir, "client-cert-file")?;
        let key = config_file_in(dir, "client-key-file")?;
        match (cert, key) {
            (Some(cert), Some(key)) => return Ok(Some(ClientCert { cert, key })),
            (Some(cert), None) => bail!("{} has no client-key-file next to it", cert.display()),
            (None, Some(key)) => bail!("{} has no client-cert-file next to it", key.display()),
            (None, None) => {}
        }
    }
    Ok(None)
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
            find_config_file(&dirs, "server-ca-file").unwrap(),
            Some(dirs[1].join("server-ca-file"))
        );
        assert_eq!(find_config_file(&dirs, "api-key").unwrap(), None);
    }

    #[test]
    fn test_find_config_file_prefers_the_earlier_dir() {
        let (_tmp, dirs) = config_dirs_with(&[&["server-ca-file"], &["server-ca-file"]]);
        assert_eq!(
            find_config_file(&dirs, "server-ca-file").unwrap(),
            Some(dirs[0].join("server-ca-file"))
        );
    }

    #[test]
    fn test_find_config_file_finds_a_dangling_symlink() {
        let (_tmp, dirs) = config_dirs_with(&[&[], &["server-ca-file"]]);
        let dangling = dirs[0].join("server-ca-file");
        std::os::unix::fs::symlink("gone", &dangling).unwrap();
        assert_eq!(
            find_config_file(&dirs, "server-ca-file").unwrap(),
            Some(dangling)
        );
    }

    #[test]
    fn test_find_config_file_skips_a_dir_that_is_a_file() {
        let (_tmp, mut dirs) = config_dirs_with(&[&["not-a-dir"], &["server-ca-file"]]);
        dirs[0].push("not-a-dir");
        assert_eq!(
            find_config_file(&dirs, "server-ca-file").unwrap(),
            Some(dirs[1].join("server-ca-file"))
        );
    }

    #[test]
    fn test_find_config_file_fails_when_it_cannot_look() {
        let (_tmp, dirs) = config_dirs_with(&[&[], &["server-ca-file"]]);
        // a symlink loop fails for root too, unlike a directory without x
        std::os::unix::fs::symlink("server-ca-file", dirs[0].join("server-ca-file")).unwrap();
        let looped = vec![dirs[0].join("server-ca-file"), dirs[1].clone()];
        let err = format!(
            "{:#}",
            find_config_file(&looped, "server-ca-file").unwrap_err()
        );
        assert!(err.contains(&looped[0].display().to_string()), "{err}");
    }

    #[test]
    fn test_find_client_cert_refuses_half_a_pair() {
        for (half, missing) in [
            ("client-cert-file", "client-key-file"),
            ("client-key-file", "client-cert-file"),
        ] {
            let (_tmp, dirs) =
                config_dirs_with(&[&[half], &["client-cert-file", "client-key-file"]]);
            let err = find_client_cert(&dirs).unwrap_err().to_string();
            assert_eq!(
                err,
                format!(
                    "{} has no {missing} next to it",
                    dirs[0].join(half).display()
                )
            );
        }
    }

    #[test]
    fn test_find_client_cert_takes_cert_and_key_from_one_dir() {
        let (_tmp, dirs) =
            config_dirs_with(&[&["known-hosts"], &["client-cert-file", "client-key-file"]]);
        let found = find_client_cert(&dirs).unwrap().unwrap();
        assert_eq!(found.cert, dirs[1].join("client-cert-file"));
        assert_eq!(found.key, dirs[1].join("client-key-file"));
    }
}
