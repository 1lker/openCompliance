use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use super::super::evidence_store;

const DEFAULT_DIRECTORY: &str = "open-compliance/evidence";

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
async fn a_configured_directory_wins_over_the_example_default() {
    let configured = tempfile::tempdir().unwrap();
    fs::set_permissions(configured.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let working = tempfile::tempdir().unwrap();
    let store = evidence_store(Some(configured.path().into()), Some(working.path()), true)
        .unwrap()
        .unwrap();
    let digest = store
        .write(b"stored where it was configured".to_vec())
        .await
        .unwrap();
    assert!(configured.path().join("objects").join(digest).is_file());
    assert!(!working.path().join("open-compliance").exists());
}

#[test]
fn a_bad_configured_directory_is_an_error_and_never_falls_back_to_the_default() {
    let working = tempfile::tempdir().unwrap();
    let missing = working.path().join("missing");
    assert!(evidence_store(Some(missing.into()), Some(working.path()), true).is_err());
    assert!(!working.path().join("open-compliance").exists());
}

#[test]
fn an_empty_setting_counts_as_unset() {
    let working = tempfile::tempdir().unwrap();
    assert!(
        evidence_store(Some("".into()), Some(working.path()), true)
            .unwrap()
            .is_some()
    );
    assert!(working.path().join(DEFAULT_DIRECTORY).is_dir());
}

#[test]
fn outside_the_example_without_a_setting_there_is_no_store() {
    assert!(evidence_store(None, None, true).unwrap().is_none());
}

#[test]
fn the_example_default_is_created_owner_only_with_its_parents_and_opened_by_the_commands() {
    let working = tempfile::tempdir().unwrap();
    let directory = working.path().join(DEFAULT_DIRECTORY);
    assert!(
        evidence_store(None, Some(working.path()), true)
            .unwrap()
            .is_some()
    );
    assert_eq!(mode(&working.path().join("open-compliance")), 0o700);
    assert_eq!(mode(&directory), 0o700);
    assert!(
        evidence_store(None, Some(working.path()), false)
            .unwrap()
            .is_some()
    );
}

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
