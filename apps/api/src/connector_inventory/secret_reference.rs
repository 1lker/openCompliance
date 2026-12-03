//! Secret references: where a connector secret is read from, never the secret itself.
//!
//! A reference is a file name inside the connector secret directory, or an absolute path
//! inside it. The value read from it stays in memory and is never stored, returned or logged.

use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};

use crate::oidc_routes::setting;

/// The directory every runtime secret reference must resolve inside.
pub(crate) const SECRET_DIRECTORY_SETTING: &str = "OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReferenceError {
    /// A parent component, a path or link outside the directory, or not a regular file.
    Refused,
    /// The reference names nothing that can be read.
    Unreadable,
}

/// The configured secret directory, checked at startup. Without it, runtime references
/// are unavailable and the environment settings stay the only source.
pub(crate) fn configured_directory() -> io::Result<Option<PathBuf>> {
    let Some(value) = setting(SECRET_DIRECTORY_SETTING) else {
        return Ok(None);
    };
    let invalid = || {
        io::Error::other(
            "OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY must be an absolute path to an existing directory",
        )
    };
    let path = Path::new(&value);
    if !path.is_absolute() {
        return Err(invalid());
    }
    let canonical = fs::canonicalize(path).map_err(|_| invalid())?;
    if !fs::metadata(&canonical).map_err(|_| invalid())?.is_dir() {
        return Err(invalid());
    }
    Ok(Some(canonical))
}

/// Resolves a reference inside `directory`, which must already be canonical.
pub(crate) fn resolve(directory: &Path, reference: &str) -> Result<PathBuf, ReferenceError> {
    let candidate = Path::new(reference);
    if reference.is_empty()
        || reference.trim() != reference
        || reference.contains('\0')
        || candidate
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        || (candidate.is_absolute() && !candidate.starts_with(directory))
    {
        return Err(ReferenceError::Refused);
    }
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        directory.join(candidate)
    };
    let canonical = fs::canonicalize(&joined).map_err(|_| ReferenceError::Unreadable)?;
    if !canonical.starts_with(directory) || canonical == directory {
        return Err(ReferenceError::Refused);
    }
    let metadata = fs::metadata(&canonical).map_err(|_| ReferenceError::Unreadable)?;
    if !metadata.is_file() {
        return Err(ReferenceError::Refused);
    }
    Ok(canonical)
}

/// Reads the secret a reference names, for a dry read or the next run.
pub(crate) fn read(directory: &Path, reference: &str) -> Result<Vec<u8>, ReferenceError> {
    let path = resolve(directory, reference)?;
    fs::read(path).map_err(|_| ReferenceError::Unreadable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(root.path()).unwrap();
        let secrets = canonical.join("secrets");
        fs::create_dir(&secrets).unwrap();
        fs::write(secrets.join("github_app_key"), b"key").unwrap();
        fs::write(canonical.join("outside"), b"outside").unwrap();
        (root, canonical, secrets)
    }

    #[test]
    fn references_resolve_only_to_regular_files_inside_the_directory() {
        let (_root, canonical, secrets) = directory();
        assert_eq!(
            resolve(&secrets, "github_app_key").unwrap(),
            secrets.join("github_app_key")
        );
        let absolute = secrets.join("github_app_key");
        assert!(resolve(&secrets, absolute.to_str().unwrap()).is_ok());

        for refused in [
            "../outside",
            "nested/../../outside",
            "./github_app_key",
            "",
            " github_app_key",
        ] {
            assert_eq!(
                resolve(&secrets, refused),
                Err(ReferenceError::Refused),
                "{refused}"
            );
        }
        let outside = canonical.join("outside");
        assert_eq!(
            resolve(&secrets, outside.to_str().unwrap()),
            Err(ReferenceError::Refused)
        );

        std::os::unix::fs::symlink(&outside, secrets.join("escape")).unwrap();
        assert_eq!(resolve(&secrets, "escape"), Err(ReferenceError::Refused));
        std::os::unix::fs::symlink(secrets.join("github_app_key"), secrets.join("inside")).unwrap();
        assert!(resolve(&secrets, "inside").is_ok());

        fs::create_dir(secrets.join("folder")).unwrap();
        assert_eq!(resolve(&secrets, "folder"), Err(ReferenceError::Refused));
        assert_eq!(
            resolve(&secrets, "missing"),
            Err(ReferenceError::Unreadable)
        );
    }
}
