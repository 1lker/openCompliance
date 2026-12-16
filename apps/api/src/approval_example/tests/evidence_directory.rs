use std::{fs, os::unix::fs::PermissionsExt};

use super::super::evidence_store;

const DEFAULT_DIRECTORY: &str = "open-compliance/evidence";

#[test]
fn an_unusable_example_directory_is_named_by_its_absolute_path() {
    let working = tempfile::tempdir().unwrap();
    let directory = working.path().join(DEFAULT_DIRECTORY);

    let commands = evidence_store(None, Some(working.path()), false)
        .err()
        .unwrap();
    assert!(
        commands
            .to_string()
            .contains(&directory.display().to_string())
    );
    assert!(!directory.exists(), "a command never creates the directory");

    fs::write(working.path().join("open-compliance"), b"in the way").unwrap();
    let start = evidence_store(None, Some(working.path()), true)
        .err()
        .unwrap();
    assert!(start.to_string().contains(&directory.display().to_string()));

    fs::remove_file(working.path().join("open-compliance")).unwrap();
    fs::create_dir_all(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    let loose = evidence_store(None, Some(working.path()), true)
        .err()
        .unwrap();
    assert!(loose.to_string().contains(&directory.display().to_string()));
}
