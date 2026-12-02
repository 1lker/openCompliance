use serde_json::json;

use super::*;

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MERGE: &str = "2026-01-02T12:00:00Z";
const CHECKED: &str = "2026-01-03T00:00:00Z";

fn capture() -> Value {
    json!({
        "formatVersion": 1,
        "repositoryId": 31,
        "repository": "example/widget",
        "pullRequest": 7,
        "evaluation": {
            "ruleVersion": github_approval::RULE_VERSION,
            "outcome": "passed",
        },
        "snapshot": {
            "authorId": 1,
            "mergedAt": MERGE,
            "headSha": HEAD,
            "reviewsComplete": true,
            "dismissalHistoryComplete": true,
            "reviews": [{
                "id": 41,
                "reviewerId": 2,
                "submittedAt": "2026-01-02T11:00:00Z",
                "state": "approved",
                "commitSha": HEAD,
            }],
            "dismissals": [],
        },
        "reviewFailure": null,
        "dismissalFailure": null,
    })
}

fn evidence(record: &Value, status: Outcome) -> Evidence {
    Evidence {
        id: github_store::capture_identity(record.clone()).unwrap().0,
        repository: record["repository"].as_str().unwrap().to_owned(),
        checked_at: CHECKED.parse().unwrap(),
        status,
        workspace_id: "alpha".into(),
        window: None,
    }
}

fn valid_bundle() -> Vec<u8> {
    let record = capture();
    build_bundle(evidence(&record, Outcome::Passed), &record).unwrap()
}

fn make_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    for (path, bytes) in entries {
        let mut header = tar::Header::new_ustar();
        header.set_path(path).unwrap();
        header.set_size(bytes.len() as u64);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        archive.append(&header, *bytes).unwrap();
    }
    archive.into_inner().unwrap()
}

#[test]
fn writes_a_deterministic_tar_and_replays_the_exact_checked_record() {
    let first = valid_bundle();
    assert_eq!(first, valid_bundle());
    let members = unpack(first.as_slice()).unwrap();
    let manifest: Manifest = serde_json::from_slice(&members[0]).unwrap();
    assert_eq!(manifest.scope.workspace_id, "alpha");
    assert_eq!(
        manifest.source.url.as_deref(),
        Some("https://github.com/example/widget/pull/7")
    );
    assert_eq!(manifest.files.capture.sha256, sha256(&members[1]));
    assert_eq!(manifest.files.evidence.sha256, sha256(&members[2]));

    let proof = verify(first.as_slice()).unwrap();
    assert_eq!(proof.recorded_outcome, Outcome::Passed);
    assert_eq!(proof.outcome, Outcome::Passed);
    assert_eq!(proof.rule_version, github_approval::RULE_VERSION);
    assert_eq!(proof.check_id, manifest.check_id);
}

#[test]
fn uses_immutable_repository_identity_and_hashes_the_complete_archive_member() {
    let original = valid_bundle();
    let original_proof = verify(original.as_slice()).unwrap();

    let mut renamed = capture();
    renamed["repository"] = json!("new-owner/renamed-widget");
    let renamed = build_bundle(evidence(&renamed, Outcome::Passed), &renamed).unwrap();
    let renamed_proof = verify(renamed.as_slice()).unwrap();
    assert_eq!(original_proof.check_id, renamed_proof.check_id);
    assert_eq!(renamed_proof.source.repository, "new-owner/renamed-widget");

    let original_members = unpack(original.as_slice()).unwrap();
    let renamed_members = unpack(renamed.as_slice()).unwrap();
    assert_ne!(sha256(&original_members[1]), sha256(&renamed_members[1]));
    let manifest: Manifest = serde_json::from_slice(&renamed_members[0]).unwrap();
    assert_eq!(manifest.files.capture.sha256, sha256(&renamed_members[1]));
    let substituted = pack([
        &original_members[0],
        &renamed_members[1],
        &original_members[2],
    ])
    .unwrap();
    assert_eq!(
        verify(substituted.as_slice()).unwrap_err(),
        BundleError::DigestMismatch
    );

    let mut replacement = capture();
    replacement["repositoryId"] = json!(32);
    let replacement = build_bundle(evidence(&replacement, Outcome::Passed), &replacement).unwrap();
    assert_ne!(
        original_proof.check_id,
        verify(replacement.as_slice()).unwrap().check_id
    );
}

#[test]
fn verifies_incomplete_snapshots_without_claiming_a_complete_window() {
    let mut record = capture();
    record["snapshot"]["reviewsComplete"] = json!(false);
    record["reviewFailure"] = json!("unavailable");
    record["evaluation"]["outcome"] = json!("insufficient_evidence");
    let incomplete = CollectionWindow {
        from: "2026-01-02T00:00:00Z".parse().unwrap(),
        until: CHECKED.parse().unwrap(),
        complete: false,
    };
    let mut receipt = evidence(&record, Outcome::InsufficientEvidence);
    receipt.window = Some(incomplete.clone());
    let bundle = build_bundle(receipt, &record).unwrap();
    let result = verify(bundle.as_slice()).unwrap();
    assert_eq!(result.outcome, Outcome::InsufficientEvidence);

    let wrong_claim = CollectionWindow {
        complete: true,
        ..incomplete
    };
    let mut receipt = evidence(&record, Outcome::InsufficientEvidence);
    receipt.window = Some(wrong_claim);
    assert_eq!(
        build_bundle(receipt, &record).unwrap_err(),
        BundleError::InvalidManifest
    );
}

#[test]
fn uses_source_classification_and_derives_links_for_legacy_github_records() {
    let mut record = capture();
    record.as_object_mut().unwrap().remove("repositoryId");
    let legacy = build_bundle(evidence(&record, Outcome::Passed), &record).unwrap();
    let proof = verify(legacy.as_slice()).unwrap();
    assert_eq!(proof.source.kind, SourceKind::Github);
    assert_eq!(proof.source.repository_id, None);
    let members = unpack(legacy.as_slice()).unwrap();
    assert_eq!(
        proof.check_id,
        format!("github-approval-{}", sha256(&members[1]))
    );

    assert_eq!(
        proof.source.url.as_deref(),
        Some("https://github.com/example/widget/pull/7")
    );

    record["source"] = json!("synthetic_example");
    record["repository"] = json!("example/approval-demo");
    let synthetic = build_bundle(evidence(&record, Outcome::Passed), &record).unwrap();
    let proof = verify(synthetic.as_slice()).unwrap();
    assert_eq!(proof.source.kind, SourceKind::SyntheticExample);
    assert_eq!(proof.source.repository_id, None);
    assert_eq!(proof.source.url, None);
    let members = unpack(synthetic.as_slice()).unwrap();
    assert_eq!(
        proof.check_id,
        format!("github-approval-{}", sha256(&members[1]))
    );
}

#[test]
fn rejects_missing_duplicate_unknown_and_hidden_entries() {
    let [manifest, capture, evidence] = unpack(valid_bundle().as_slice()).unwrap();
    let valid = [
        ("manifest.json", manifest.as_slice()),
        ("capture.json", capture.as_slice()),
        ("evidence.json", evidence.as_slice()),
    ];
    assert_eq!(
        verify(make_tar(&valid[..2]).as_slice()).unwrap_err(),
        BundleError::MissingFile
    );

    let mut duplicate = valid.to_vec();
    duplicate.push(("capture.json", capture.as_slice()));
    assert_eq!(
        verify(make_tar(&duplicate).as_slice()).unwrap_err(),
        BundleError::DuplicateFile
    );

    let mut unexpected = valid.to_vec();
    unexpected.push(("nested/capture.json", capture.as_slice()));
    assert_eq!(
        verify(make_tar(&unexpected).as_slice()).unwrap_err(),
        BundleError::UnexpectedFile
    );

    let mut hidden = make_tar(&valid);
    hidden.extend(make_tar(&[("evidence.json", evidence.as_slice())]));
    assert_eq!(
        verify(hidden.as_slice()).unwrap_err(),
        BundleError::InvalidArchive
    );
    let mut truncated = make_tar(&valid);
    truncated.truncate(truncated.len() - TAR_BLOCK);
    assert_eq!(
        verify(truncated.as_slice()).unwrap_err(),
        BundleError::InvalidArchive
    );
}

#[test]
fn refuses_a_link_at_an_expected_member_path() {
    let mut writer = tar::Builder::new(Vec::new());
    let mut symlink = tar::Header::new_ustar();
    symlink.set_entry_type(tar::EntryType::Symlink);
    symlink.set_path("evidence.json").unwrap();
    symlink.set_link_name("target.json").unwrap();
    symlink.set_size(0);
    symlink.set_cksum();
    writer.append(&symlink, &[][..]).unwrap();
    let archive = writer.into_inner().unwrap();
    assert_eq!(
        verify(archive.as_slice()).unwrap_err(),
        BundleError::UnexpectedFile
    );
}

#[test]
fn checks_both_digests_before_interpreting_file_content() {
    let [manifest, capture, evidence] = unpack(valid_bundle().as_slice()).unwrap();
    assert_eq!(
        verify(
            pack([&manifest, b"not JSON", &evidence])
                .unwrap()
                .as_slice()
        )
        .unwrap_err(),
        BundleError::DigestMismatch
    );
    assert_eq!(
        verify(pack([&manifest, &capture, b"not JSON"]).unwrap().as_slice()).unwrap_err(),
        BundleError::DigestMismatch
    );
}

#[test]
fn rejects_unsupported_versions_and_tampered_manifest_provenance() {
    let [manifest, capture, evidence] = unpack(valid_bundle().as_slice()).unwrap();
    let mut manifest: Manifest = serde_json::from_slice(&manifest).unwrap();
    manifest.format_version = FORMAT_VERSION + 1;
    let encoded = serde_json::to_vec(&manifest).unwrap();
    assert_eq!(
        verify(pack([&encoded, &capture, &evidence]).unwrap().as_slice()).unwrap_err(),
        BundleError::UnsupportedFormat
    );

    manifest.format_version = FORMAT_VERSION;
    manifest.source.url = Some("https://example.invalid/pulls/7".into());
    let encoded = serde_json::to_vec(&manifest).unwrap();
    assert_eq!(
        verify(pack([&encoded, &capture, &evidence]).unwrap().as_slice()).unwrap_err(),
        BundleError::InvalidManifest
    );
}

#[test]
fn rejects_capture_fields_outside_the_typed_record_and_recomputed_outcome_mismatches() {
    let mut extra = capture();
    extra["snapshot"]["reviews"][0]["unknownField"] = json!("foreign-source-data");
    assert_eq!(
        build_bundle(evidence(&extra, Outcome::Passed), &extra).unwrap_err(),
        BundleError::InvalidCapture
    );

    let mut mismatch = capture();
    mismatch["evaluation"]["outcome"] = json!("failed");
    assert_eq!(
        build_bundle(evidence(&mismatch, Outcome::Failed), &mismatch).unwrap_err(),
        BundleError::OutcomeMismatch
    );
}

#[test]
fn rejects_source_failures_that_contradict_complete_coverage_without_a_complete_window() {
    let [original_manifest, _, _] = unpack(valid_bundle().as_slice()).unwrap();
    for failure in ["reviewFailure", "dismissalFailure"] {
        let mut record = capture();
        record[failure] = json!("unavailable");
        record.sort_all_objects();

        let receipt = evidence(&record, Outcome::Passed);
        let mut manifest: Manifest = serde_json::from_slice(&original_manifest).unwrap();
        manifest.check_id = receipt.id.clone();
        let capture_bytes = serde_json::to_vec(&record).unwrap();
        let evidence_bytes = serde_json::to_vec(&receipt).unwrap();
        manifest.files.capture.sha256 = sha256(&capture_bytes);
        manifest.files.evidence.sha256 = sha256(&evidence_bytes);
        let encoded = serde_json::to_vec(&manifest).unwrap();
        let archive = pack([&encoded, &capture_bytes, &evidence_bytes]).unwrap();
        assert_eq!(
            verify(archive.as_slice()).unwrap_err(),
            BundleError::InvalidCapture,
            "{failure}"
        );
        assert_eq!(
            build_bundle(receipt, &record).unwrap_err(),
            BundleError::InvalidCapture,
            "{failure}"
        );

        let mut receipt = evidence(&record, Outcome::Passed);
        receipt.window = Some(CollectionWindow {
            from: "2026-01-02T00:00:00Z".parse().unwrap(),
            until: CHECKED.parse().unwrap(),
            complete: false,
        });
        assert_eq!(
            build_bundle(receipt, &record).unwrap_err(),
            BundleError::InvalidCapture,
            "{failure}"
        );
    }
}

#[test]
fn rejects_isolated_manifest_scope_edits_with_intact_artifact_digests() {
    let record = capture();
    let mut receipt = evidence(&record, Outcome::Passed);
    receipt.window = Some(CollectionWindow {
        from: "2026-01-02T00:00:00Z".parse().unwrap(),
        until: CHECKED.parse().unwrap(),
        complete: true,
    });
    let bundle = build_bundle(receipt, &record).unwrap();
    let [manifest, capture, evidence] = unpack(bundle.as_slice()).unwrap();
    let original: Value = serde_json::from_slice(&manifest).unwrap();
    let mut changed_workspace = original.clone();
    changed_workspace["scope"]["workspaceId"] = json!("beta");
    let mut changed_window = original;
    changed_window["window"]["from"] = json!("2026-01-01T00:00:00Z");

    for altered in [changed_workspace, changed_window] {
        let encoded = serde_json::to_vec(&altered).unwrap();
        let archive = pack([&encoded, &capture, &evidence]).unwrap();
        assert_eq!(
            verify(archive.as_slice()).unwrap_err(),
            BundleError::InvalidManifest
        );
    }
}

#[test]
fn bounds_archive_and_member_bytes() {
    assert_eq!(
        verify(std::io::repeat(0)).unwrap_err(),
        BundleError::TooLarge
    );
    let oversized = vec![0; MEMBERS[0].1 + 1];
    assert_eq!(
        verify(make_tar(&[("manifest.json", &oversized)]).as_slice()).unwrap_err(),
        BundleError::TooLarge
    );
}
