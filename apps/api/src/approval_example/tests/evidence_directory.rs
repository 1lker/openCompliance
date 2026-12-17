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

    // The optional pack is untrusted: validate all names, sizes and file bytes before seeding.
    use super::super::demo_pack;
    use open_compliance_controls::evidence_documents::settings::DocumentLimits;
    use std::os::unix::fs::symlink;
    let pack = tempfile::tempdir().unwrap();
    fs::write(pack.path().join("note.txt"), "example notes").unwrap();
    let entry = serde_json::json!({"key":"note", "title":"Example notes", "source":"evidence/note.txt", "output":"note.txt", "render":"copy", "classification":"internal", "ownerRole":"operator", "kind":"evidence"});
    let save = |files: serde_json::Value| {
        fs::write(
            pack.path().join("manifest.json"),
            serde_json::to_vec(&serde_json::json!({"files":files})).unwrap(),
        )
        .unwrap()
    };
    let limits = DocumentLimits::default();
    save(serde_json::json!([entry.clone()]));
    assert!(demo_pack::load(pack.path(), &limits).is_ok());
    for output in ["../outside.txt", "/tmp/outside.txt", "sub/note.txt"] {
        let mut bad = entry.clone();
        bad["output"] = output.into();
        save(serde_json::json!([bad]));
        assert!(demo_pack::load(pack.path(), &limits).is_err(), "{output}");
    }
    save(serde_json::json!([entry.clone(), entry.clone()]));
    assert!(demo_pack::load(pack.path(), &limits).is_err());
    save(serde_json::json!(vec![entry.clone(); 101]));
    assert!(demo_pack::load(pack.path(), &limits).is_err());
    let mut deceptive = entry.clone();
    deceptive["title"] = "Review\u{202e}txt".into();
    save(serde_json::json!([deceptive]));
    assert!(demo_pack::load(pack.path(), &limits).is_err());
    save(serde_json::json!([entry]));
    fs::remove_file(pack.path().join("note.txt")).unwrap();
    assert!(
        demo_pack::load(pack.path(), &limits)
            .err()
            .unwrap()
            .to_string()
            .contains("note.txt")
    );
    let outside = tempfile::NamedTempFile::new().unwrap();
    symlink(outside.path(), pack.path().join("note.txt")).unwrap();
    assert!(
        demo_pack::load(pack.path(), &limits)
            .err()
            .unwrap()
            .to_string()
            .contains("note.txt")
    );
    fs::remove_file(pack.path().join("note.txt")).unwrap();
    fs::write(outside.path(), "Valid text, but linked outside.\n").unwrap();
    fs::hard_link(outside.path(), pack.path().join("note.txt")).unwrap();
    assert!(demo_pack::load(pack.path(), &limits).is_err());
    fs::remove_file(pack.path().join("note.txt")).unwrap();
    fs::write(
        pack.path().join("note.txt"),
        vec![b'x'; limits.max_bytes() + 1],
    )
    .unwrap();
    assert!(demo_pack::load(pack.path(), &limits).is_err());
}
