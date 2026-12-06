use std::io::Write;

use flate2::{Compression, write::GzEncoder};
use serde_json::json;

use super::{
    archive::{ArchiveError, AttachmentPayload, parse_ciso_backup_archive},
    constants::{MAX_ARCHIVE_TAR_BYTES, POLICY_CONTENT_MAX},
    html::{PolicyTextOutcome, convert_policy_html},
    plan::match_shipped_framework,
};

const FIXTURE_ARCHIVE: &[u8] =
    include_bytes!("../../../../../web/tests/fixtures/ciso-assistant-backup-full.tar.gz");

fn gzip_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// Builds a raw ustar `.tar.gz` with configurable typeflag so unit tests can construct
/// adversarial entries (`..`, absolute paths, symlinks, duplicate paths, oversized streams).
fn build_raw_ustar_gz(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, typeflag, data) in entries {
        let mut header = [0_u8; 512];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = *typeflag;
        if *typeflag == b'2' {
            header[157..168].copy_from_slice(b"/etc/passwd");
        }
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let checksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(checksum.as_bytes());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);
    gzip_bytes(&tar)
}

#[test]
fn parses_shared_ciso_assistant_fixture_and_flags_oversized_attachment_without_buffering() {
    let parsed = parse_ciso_backup_archive(FIXTURE_ARCHIVE).unwrap();
    assert_eq!(parsed.archive_digest.len(), 64);
    assert_eq!(
        parsed.source_workspace_id,
        "10000000-0000-4000-8000-000000000001"
    );
    assert_eq!(
        parsed.source_workspace_name.as_deref(),
        Some("Northwind Security Program")
    );
    assert!(!parsed.objects.is_empty());
    assert_eq!(parsed.manifest.len(), 6);

    let valid_key = ("50000000-0000-4000-8000-000000000001".to_owned(), 1);
    let valid_path = parsed.attachments_by_key.get(&valid_key).unwrap();
    let valid = parsed.attachments_by_path.get(valid_path).unwrap();
    assert_eq!(valid.file_name, "q3-access-review.pdf");
    assert!(matches!(&valid.payload, AttachmentPayload::Bytes(b) if b.starts_with(b"%PDF-1.7")));

    let oversized_key = ("50000000-0000-4000-8000-000000000004".to_owned(), 1);
    let oversized_path = parsed.attachments_by_key.get(&oversized_key).unwrap();
    let oversized = parsed.attachments_by_path.get(oversized_path).unwrap();
    assert!(matches!(
        oversized.payload,
        AttachmentPayload::Oversized {
            declared_size: 8_388_617
        }
    ));
}

#[test]
fn strips_common_single_root_directory_prefix_in_backup_archive() {
    let dump = gzip_bytes(
        &serde_json::to_vec(&json!([
            {
                "model": "core.folder",
                "pk": "aaaaaaaa-0000-4000-8000-000000000001",
                "fields": { "name": "Wrapped Export" }
            }
        ]))
        .unwrap(),
    );
    let archive = build_raw_ustar_gz(&[
        ("ciso-export-2026/backup.json.gz", b'0', &dump),
        (
            "ciso-export-2026/attachments/evidence-revisions/ev1_v1_notes.txt",
            b'0',
            b"synthetic notes",
        ),
    ]);
    let parsed = parse_ciso_backup_archive(&archive).unwrap();
    assert_eq!(
        parsed.source_workspace_name.as_deref(),
        Some("Wrapped Export")
    );
    assert!(
        parsed
            .attachments_by_path
            .contains_key("attachments/evidence-revisions/ev1_v1_notes.txt")
    );
}

#[test]
fn rejects_empty_corrupt_traversal_symlink_duplicate_and_bomb_archives() {
    assert_eq!(
        parse_ciso_backup_archive(&[]).unwrap_err(),
        ArchiveError::Empty
    );
    assert!(matches!(
        parse_ciso_backup_archive(b"plain text"),
        Err(ArchiveError::Invalid(_))
    ));

    let valid_dump = gzip_bytes(b"[]");

    // Missing backup.json.gz
    let missing_dump = build_raw_ustar_gz(&[("backup-manifest.jsonl", b'0', b"")]);
    assert!(matches!(
        parse_ciso_backup_archive(&missing_dump),
        Err(ArchiveError::Invalid(_))
    ));

    // Corrupt JSON in backup.json.gz
    let bad_json = gzip_bytes(b"{not-an-array}");
    let bad_dump_archive = build_raw_ustar_gz(&[("backup.json.gz", b'0', &bad_json)]);
    assert!(matches!(
        parse_ciso_backup_archive(&bad_dump_archive),
        Err(ArchiveError::Invalid(_))
    ));

    // Corrupt backup-manifest.jsonl
    let bad_manifest = build_raw_ustar_gz(&[
        ("backup.json.gz", b'0', &valid_dump),
        ("backup-manifest.jsonl", b'0', b"{broken jsonl}\n"),
    ]);
    assert!(matches!(
        parse_ciso_backup_archive(&bad_manifest),
        Err(ArchiveError::Invalid(_))
    ));

    // Path traversal
    let traversal = build_raw_ustar_gz(&[
        ("backup.json.gz", b'0', &valid_dump),
        ("../outside.txt", b'0', b"evil"),
    ]);
    assert!(matches!(
        parse_ciso_backup_archive(&traversal),
        Err(ArchiveError::Invalid(_))
    ));

    // Absolute path
    let absolute = build_raw_ustar_gz(&[
        ("backup.json.gz", b'0', &valid_dump),
        ("/etc/passwd", b'0', b"evil"),
    ]);
    assert!(matches!(
        parse_ciso_backup_archive(&absolute),
        Err(ArchiveError::Invalid(_))
    ));

    // Symlink entry
    let symlink = build_raw_ustar_gz(&[
        ("backup.json.gz", b'0', &valid_dump),
        ("attachments/evidence-revisions/link.pdf", b'2', b""),
    ]);
    assert!(matches!(
        parse_ciso_backup_archive(&symlink),
        Err(ArchiveError::Invalid(_))
    ));

    // Duplicate path
    let duplicate = build_raw_ustar_gz(&[
        ("backup.json.gz", b'0', &valid_dump),
        ("backup.json.gz", b'0', &valid_dump),
    ]);
    assert!(matches!(
        parse_ciso_backup_archive(&duplicate),
        Err(ArchiveError::Invalid(_))
    ));

    // Gzip bomb expanding past MAX_ARCHIVE_TAR_BYTES (16 MiB)
    let bomb_tar = vec![0_u8; MAX_ARCHIVE_TAR_BYTES + 4096];
    let bomb_gz = gzip_bytes(&bomb_tar);
    assert_eq!(
        parse_ciso_backup_archive(&bomb_gz).unwrap_err(),
        ArchiveError::TooLarge
    );

    // Valid tar entry whose decompressed payload expands past MAX_ARCHIVE_TAR_BYTES (16 MiB)
    // must still return TooLarge (413) rather than Invalid (400).
    let giant_entry = vec![b'A'; MAX_ARCHIVE_TAR_BYTES + 4096];
    let tar_entry_bomb = build_raw_ustar_gz(&[
        ("backup.json.gz", b'0', &valid_dump),
        (
            "attachments/evidence-revisions/ev1_v1_bomb.txt",
            b'0',
            &giant_entry,
        ),
    ]);
    assert!(tar_entry_bomb.len() < 1024 * 1024);
    assert_eq!(
        parse_ciso_backup_archive(&tar_entry_bomb).unwrap_err(),
        ArchiveError::TooLarge
    );
}

#[test]
fn converts_policy_html_to_plain_text_and_enforces_limit_and_plain_text_rules() {
    let clean = convert_policy_html(
        "<h1>Access Control Policy</h1>\
         <style>body { color: red; }</style>\
         <script>alert('xss')</script>\
         <p>Least privilege &amp; quarterly review &lt;required&gt;.</p>\
         <ul><li>Unique accounts</li><li>Revoke on departure</li></ul>",
    );
    assert_eq!(clean.stripped_images, 0);
    let PolicyTextOutcome::Valid { text, char_count } = clean.outcome else {
        panic!("expected valid conversion, got {:?}", clean.outcome);
    };
    assert_eq!(char_count, text.chars().count());
    assert!(text.contains("Access Control Policy"));
    assert!(text.contains("Least privilege & quarterly review <required>."));
    assert!(text.contains("- Unique accounts"));
    assert!(!text.contains("alert("));
    assert!(!text.contains("color: red"));

    // Counts stripped embedded images.
    let with_img = convert_policy_html(
        "<p>Diagram below</p><img src=\"https://example.invalid/a.png\" /><img src=\"b.png\">",
    );
    assert_eq!(with_img.stripped_images, 2);
    assert!(matches!(with_img.outcome, PolicyTextOutcome::Valid { .. }));

    // Empty / tag-only HTML.
    assert_eq!(
        convert_policy_html("<div>  <br/> </div>").outcome,
        PolicyTextOutcome::Empty
    );

    // Exact 16,000-char limit succeeds; 16,001 chars fails.
    let at_limit = "a".repeat(POLICY_CONTENT_MAX);
    assert!(matches!(
        convert_policy_html(&at_limit).outcome,
        PolicyTextOutcome::Valid {
            char_count: POLICY_CONTENT_MAX,
            ..
        }
    ));
    let over_limit = format!("<p>{}</p>", "a".repeat(POLICY_CONTENT_MAX + 1));
    assert_eq!(
        convert_policy_html(&over_limit).outcome,
        PolicyTextOutcome::ExceedsCharLimit {
            char_count: POLICY_CONTENT_MAX + 1
        }
    );

    // Disallowed control characters.
    assert_eq!(
        convert_policy_html("<p>Hello\u{0007}world</p>").outcome,
        PolicyTextOutcome::DisallowedCharacters
    );

    // Disallowed Markdown tokens (# heading line, **, backticks).
    for disallowed in [
        "<p># Heading</p>",
        "<p>Use **bold** markers</p>",
        "<p>Run `sudo` carefully</p>",
    ] {
        assert_eq!(
            convert_policy_html(disallowed).outcome,
            PolicyTextOutcome::UnsupportedMarkup,
            "expected UnsupportedMarkup for {disallowed}"
        );
    }
}

#[test]
fn matches_shipped_frameworks_and_leaves_unknown_or_legacy_unmapped() {
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:soc2-2017"),
            Some("SOC2-2017"),
            Some("SOC 2 Security"),
        ),
        Some(("aicpa-soc2-security", "2017"))
    );
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:iso27001-2022"),
            Some("ISO-27001-2022"),
            None,
        ),
        Some(("iso-iec-27001", "2022"))
    );
    assert_eq!(
        match_shipped_framework(Some("urn:intuitem:risk:framework:gdpr"), None, None),
        Some(("eu-gdpr", "2016-679"))
    );
    assert_eq!(
        match_shipped_framework(Some("urn:intuitem:risk:framework:tr-kvkk"), None, None),
        Some(("tr-kvkk", "6698-2024"))
    );
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:tr-big-rehberi"),
            None,
            None
        ),
        Some(("tr-big-rehberi", "1.1-2026-03"))
    );
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:au-essential-eight"),
            None,
            None,
        ),
        Some(("au-essential-eight", "2023-11-ism-2026.09.4"))
    );
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:nist-csf-2.0"),
            Some("NIST-CSF-2.0"),
            Some("NIST CSF 2.0"),
        ),
        None
    );
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:iso27001-2013"),
            Some("ISO-27001-2013"),
            Some("ISO/IEC 27001:2013"),
        ),
        None
    );
}

#[test]
fn uk_gdpr_and_all_twelve_shipped_packs_match_by_their_own_identifiers_without_substrings() {
    // UK GDPR must match uk-gdpr and NEVER eu-gdpr.
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:uk-gdpr"),
            Some("UK-GDPR"),
            Some("UK GDPR"),
        ),
        Some(("uk-gdpr", "2016-679-uk-2026-09-30"))
    );
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:uk-gdpr-2016-679-uk-2026-09-30"),
            None,
            None,
        ),
        Some(("uk-gdpr", "2016-679-uk-2026-09-30"))
    );
    assert_eq!(
        match_shipped_framework(None, None, Some("UK GDPR")),
        Some(("uk-gdpr", "2016-679-uk-2026-09-30"))
    );

    // Substring overlaps must NEVER match a shipped pack.
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:custom-gdpr-addendum"),
            Some("MY-GDPR"),
            Some("Internal GDPR Checklist"),
        ),
        None
    );
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:soc2-custom-overlay"),
            Some("CUSTOM-SOC2"),
            Some("Custom SOC 2 Overlay"),
        ),
        None
    );
    assert_eq!(
        match_shipped_framework(
            Some("urn:intuitem:risk:framework:uk-gdpr-supplement"),
            None,
            None,
        ),
        None
    );

    // Every shipped pack in the catalogue must match by its own identifiers.
    let shipped_cases: [(&str, &str, &str, Option<&str>); 12] = [
        (
            "aicpa-soc2-security",
            "2017",
            "SOC 2 Security (Common Criteria)",
            Some("soc2"),
        ),
        ("iso-iec-27001", "2022", "ISO/IEC 27001", Some("iso27001")),
        ("eu-gdpr", "2016-679", "GDPR", None),
        ("tr-kvkk", "6698-2024", "KVKK (Law No. 6698)", None),
        (
            "tr-big-rehberi",
            "1.1-2026-03",
            "Bilgi ve İletişim Güvenliği Rehberi",
            None,
        ),
        (
            "au-essential-eight",
            "2023-11-ism-2026.09.4",
            "Essential Eight (ASD)",
            None,
        ),
        (
            "eu-nis2",
            "2022-2555-2024-2690",
            "NIS2 Directive and Implementing Regulation",
            None,
        ),
        (
            "eu-dora",
            "2022-2554-l2-2024-2025",
            "DORA and Level 2 technical standards",
            None,
        ),
        ("eu-ai-act", "2024-1689-2026-07-27", "EU AI Act", None),
        ("eu-cra", "2024-2847", "Cyber Resilience Act", None),
        ("uk-gdpr", "2016-679-uk-2026-09-30", "UK GDPR", None),
        (
            "uk-cyber-essentials",
            "v3.3",
            "UK Cyber Essentials with Plus",
            None,
        ),
    ];
    assert_eq!(
        shipped_cases.len(),
        crate::framework_packs::catalogue::all().len()
    );
    for (framework, edition, name, legacy) in shipped_cases {
        let urn = format!("urn:intuitem:risk:framework:{framework}");
        let framework_edition = format!("{framework}-{edition}");
        assert_eq!(
            match_shipped_framework(Some(&urn), None, None),
            Some((framework, edition)),
            "expected URN for {framework} to match"
        );
        assert_eq!(
            match_shipped_framework(None, Some(&framework_edition), None),
            Some((framework, edition)),
            "expected framework-edition for {framework} to match"
        );
        assert_eq!(
            match_shipped_framework(None, None, Some(name)),
            Some((framework, edition)),
            "expected pack name for {framework} to match"
        );
        if let Some(legacy_fw) = legacy {
            let legacy_urn = format!("urn:intuitem:risk:framework:{legacy_fw}-{edition}");
            assert_eq!(
                match_shipped_framework(Some(&legacy_urn), None, None),
                Some((framework, edition)),
                "expected legacy-edition URN for {framework} to match"
            );
        }
    }

    // Dynamically verify every pack in `catalogue::all()` matches by its own identifiers.
    for pack in crate::framework_packs::catalogue::all() {
        let fw = pack.framework();
        let ed = pack.edition();
        let urn = format!("urn:intuitem:risk:framework:{fw}");
        let fw_ed = format!("{fw}-{ed}");
        assert_eq!(
            match_shipped_framework(Some(&urn), None, None),
            Some((fw, ed)),
            "dynamic catalogue check failed for URN {urn}"
        );
        assert_eq!(
            match_shipped_framework(None, Some(&fw_ed), None),
            Some((fw, ed)),
            "dynamic catalogue check failed for {fw_ed}"
        );
        assert_eq!(
            match_shipped_framework(None, None, Some(pack.name())),
            Some((fw, ed)),
            "dynamic catalogue check failed for name {}",
            pack.name()
        );
        if let Some(legacy_fw) = pack.legacy_framework() {
            let legacy_ed = format!("{legacy_fw}-{ed}");
            assert_eq!(
                match_shipped_framework(None, Some(&legacy_ed), None),
                Some((fw, ed)),
                "dynamic catalogue check failed for legacy {legacy_ed}"
            );
        }
    }
}

#[test]
fn streams_large_ciso_backup_exceeding_8_mib_compressed_and_16_mib_decompressed() {
    use super::{
        archive::parse_ciso_backup_file,
        constants::{MAX_ARCHIVE_TAR_BYTES, MAX_ARCHIVE_UPLOAD_BYTES},
        test_support::{build_tar_gz, incompressible_pdf_bytes},
    };

    // Three 6 MiB high-entropy PDFs -> > 18 MiB compressed (exceeds 8 MiB upload limit) AND
    // > 18 MiB decompressed (exceeds 16 MiB single-request tar cap).
    let pdf1 = incompressible_pdf_bytes(6 * 1024 * 1024, 101);
    let pdf2 = incompressible_pdf_bytes(6 * 1024 * 1024, 202);
    let pdf3 = incompressible_pdf_bytes(6 * 1024 * 1024, 303);
    let dump = gzip_bytes(
        &serde_json::to_vec(&json!([
            {
                "model": "core.folder",
                "pk": "aaaaaaaa-0000-4000-8000-000000000099",
                "fields": { "name": "Large Archive Program" }
            }
        ]))
        .unwrap(),
    );
    let archive = build_tar_gz(&[
        ("backup.json.gz", &dump),
        ("attachments/evidence-revisions/ev1_v1_part1.pdf", &pdf1),
        ("attachments/evidence-revisions/ev2_v1_part2.pdf", &pdf2),
        ("attachments/evidence-revisions/ev3_v1_part3.pdf", &pdf3),
    ]);
    assert!(
        archive.len() > MAX_ARCHIVE_UPLOAD_BYTES,
        "expected compressed archive > 8 MiB, got {} bytes",
        archive.len()
    );
    assert!(
        archive.len() > MAX_ARCHIVE_TAR_BYTES,
        "expected archive > 16 MiB, got {} bytes",
        archive.len()
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large-backup.tar.gz");
    std::fs::write(&path, &archive).unwrap();

    let from_file = parse_ciso_backup_file(&path).unwrap();
    let from_mem = parse_ciso_backup_archive(&archive).unwrap();
    assert_eq!(from_file.archive_digest, from_mem.archive_digest);
    assert_eq!(
        from_file.archive_digest,
        crate::evidence_store::sha256(&archive)
    );
    assert_eq!(
        from_file.source_workspace_name.as_deref(),
        Some("Large Archive Program")
    );
    assert_eq!(from_file.attachments_by_path.len(), 3);
    for (name, expected_len) in [
        (
            "attachments/evidence-revisions/ev1_v1_part1.pdf",
            pdf1.len(),
        ),
        (
            "attachments/evidence-revisions/ev2_v1_part2.pdf",
            pdf2.len(),
        ),
        (
            "attachments/evidence-revisions/ev3_v1_part3.pdf",
            pdf3.len(),
        ),
    ] {
        let attachment = from_file.attachments_by_path.get(name).unwrap();
        assert!(matches!(
            &attachment.payload,
            AttachmentPayload::Bytes(bytes) if bytes.len() == expected_len
        ));
    }
}

#[test]
fn migration_upload_config_validates_optional_limits_and_directory() {
    use std::os::unix::fs::PermissionsExt;

    use super::uploads::{MAX_ARCHIVE_BYTES_SETTING, UPLOAD_DIRECTORY_SETTING, configure_from};

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir_str = dir.path().to_str().unwrap().to_owned();

    // Unset leaves total staged size unlimited (None).
    let default_cfg = configure_from(&|_| None).unwrap();
    assert_eq!(default_cfg.max_staged_archive_bytes(), None);

    // Valid byte cap + private directory succeeds.
    let valid_cfg = configure_from(&|key| match key {
        MAX_ARCHIVE_BYTES_SETTING => Some("67108864".to_owned()),
        UPLOAD_DIRECTORY_SETTING => Some(dir_str.clone()),
        _ => None,
    })
    .unwrap();
    assert_eq!(valid_cfg.max_staged_archive_bytes(), Some(67_108_864));
    assert_eq!(valid_cfg.directory(), dir.path());

    // Zero or non-numeric cap fails startup validation.
    for bad in ["0", "-5", "64MiB"] {
        assert!(
            configure_from(&|key| (key == MAX_ARCHIVE_BYTES_SETTING).then(|| bad.to_owned()))
                .is_err(),
            "expected {bad} to fail"
        );
    }

    // Group/world-readable upload directory fails startup validation.
    let loose_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(loose_dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let loose_str = loose_dir.path().to_str().unwrap().to_owned();
    assert!(
        configure_from(&|key| (key == UPLOAD_DIRECTORY_SETTING).then(|| loose_str.clone()))
            .is_err()
    );
}
