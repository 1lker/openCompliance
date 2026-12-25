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
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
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
        Some(("nist-csf", "2.0"))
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
fn uk_gdpr_and_every_shipped_pack_match_by_their_own_identifiers_without_substrings() {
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
    let shipped_cases: [(&str, &str, &str, Option<&str>); 34] = [
        (
            "aicpa-soc2-security",
            "2017",
            "SOC 2 Security (Common Criteria)",
            Some("soc2"),
        ),
        (
            "aicpa-soc2-availability",
            "2017",
            "SOC 2 Availability",
            None,
        ),
        (
            "aicpa-soc2-confidentiality",
            "2017",
            "SOC 2 Confidentiality",
            None,
        ),
        (
            "aicpa-soc2-processing-integrity",
            "2017",
            "SOC 2 Processing Integrity",
            None,
        ),
        ("aicpa-soc2-privacy", "2017", "SOC 2 Privacy", None),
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
        ("nist-csf", "2.0", "NIST CSF 2.0", None),
        ("nist-sp-800-53", "r5-5.2.0", "NIST SP 800-53 Rev. 5", None),
        ("nist-sp-800-171", "r3", "NIST SP 800-171 Rev. 3", None),
        ("cmmc", "2.0-32cfr170", "CMMC 2.0", None),
        ("fedramp", "cr26-v33", "FedRAMP", None),
        ("nist-ai-rmf", "1.0", "NIST AI RMF", None),
        (
            "hipaa-security-rule",
            "45cfr164c-2020",
            "HIPAA Security Rule",
            None,
        ),
        ("ccpa-cpra", "2026", "CCPA and CPRA", None),
        ("nydfs-500", "23nycrr500-2023", "NYDFS Part 500", None),
        (
            "ftc-safeguards",
            "16cfr314-2024",
            "FTC Safeguards Rule",
            None,
        ),
        ("ca-pipeda", "2025-03-04", "PIPEDA", None),
        ("pci-dss", "4.0.1", "PCI DSS", None),
        ("iso-iec-42001", "2023", "ISO/IEC 42001", None),
        ("iso-iec-27701", "2025", "ISO/IEC 27701", None),
        ("21-cfr-part-11", "2026", "21 CFR Part 11", None),
        ("ferpa", "2026", "FERPA", None),
        ("fr-hds", "2.0", "HDS", None),
        ("iso-22301", "2019", "ISO 22301", None),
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
        archive::{parse_ciso_backup_file, parse_ciso_backup_reader},
        constants::{MAX_ARCHIVE_TAR_BYTES, MAX_ARCHIVE_UPLOAD_BYTES},
        test_support::{build_tar_gz_stored, incompressible_pdf_bytes},
    };

    // Three 5.39 MiB high-entropy PDFs -> > 16 MiB compressed (exceeds 8 MiB upload limit AND
    // 16 MiB single-request tar cap).
    let pdf1 = incompressible_pdf_bytes(5_650_000, 101);
    let pdf2 = incompressible_pdf_bytes(5_650_000, 202);
    let pdf3 = incompressible_pdf_bytes(5_650_000, 303);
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
    let archive = build_tar_gz_stored(&[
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

    // `parse_ciso_backup_file` delegates directly to `parse_ciso_backup_reader`; verify the
    // streaming reader entry point separately on a small archive so we don't decompress and hash
    // the >16 MiB archive twice in debug mode.
    let from_file = parse_ciso_backup_file(&path).unwrap();
    let small_archive = build_tar_gz_stored(&[("backup.json.gz", &dump)]);
    let from_reader = parse_ciso_backup_reader(
        std::io::Cursor::new(&small_archive),
        small_archive.len() as u64,
    )
    .unwrap();
    assert_eq!(
        from_reader.archive_digest,
        crate::evidence_store::sha256(&small_archive)
    );
    // Single-request parser keeps main's `MAX_ARCHIVE_TAR_BYTES` (16 MiB) cap.
    assert_eq!(
        parse_ciso_backup_archive(&archive).unwrap_err(),
        ArchiveError::TooLarge
    );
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

#[test]
fn default_staged_upload_survives_a_restart() {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    use super::uploads::{
        MigrationUploadConfig, configure_from, create_staged_file, generate_upload_id,
        open_staged_file_for_read, remove_staged_file, staged_file_path, write_chunk_at_offset,
    };

    let staged = b"chunk staged before the restart";
    let upload_id = generate_upload_id().unwrap();
    let first = configure_from(&|_| None).unwrap();
    create_staged_file(&first, &upload_id).unwrap();
    write_chunk_at_offset(&first, &upload_id, 0, staged).unwrap();
    drop(first);

    // A process started after the first one stopped stages into the same private directory.
    let restarted = configure_from(&|_| None).unwrap();
    assert_eq!(
        MigrationUploadConfig::default().directory(),
        restarted.directory()
    );
    let directory = std::fs::symlink_metadata(restarted.directory()).unwrap();
    assert!(directory.is_dir() && !directory.file_type().is_symlink());
    assert_eq!(directory.uid(), rustix::process::getuid().as_raw());
    assert_eq!(directory.permissions().mode() & 0o777, 0o700);

    let mut read_back = Vec::new();
    open_staged_file_for_read(&restarted, &upload_id, staged.len() as u64)
        .unwrap()
        .read_to_end(&mut read_back)
        .unwrap();
    assert_eq!(read_back, staged);

    // The restarted process unlinks the file the way its expiry sweep does for an expired session.
    remove_staged_file(&restarted, &upload_id);
    assert!(!staged_file_path(&restarted, &upload_id).exists());
}

fn compressible_csv_bytes(target_size: usize, label: &str) -> Vec<u8> {
    let header = b"account,role,reviewed_on,disposition,batch\n";
    let row = format!("member-001,operator,2026-08-15,approved,{label}\n");
    assert!(target_size >= header.len());
    let mut out = Vec::with_capacity(target_size);
    out.extend_from_slice(header);
    while out.len() + row.len() <= target_size {
        out.extend_from_slice(row.as_bytes());
    }
    if out.len() < target_size {
        out.resize(target_size - 1, b'a');
        out.push(b'\n');
    }
    assert_eq!(out.len(), target_size);
    out
}

#[test]
fn staged_parser_accepts_compressible_ciso_and_drata_backups_exceeding_two_x_expansion() {
    use super::{
        archive::parse_ciso_backup_file,
        constants::MAX_ARCHIVE_UPLOAD_BYTES,
        drata_snapshot::{DRATA_SNAPSHOT_JSON_NAME, parse_drata_snapshot_file},
        test_support::{build_tar_gz, incompressible_pdf_bytes},
    };

    // Two 4.25 MiB high-entropy PDFs + four 3.34 MiB compressible CSVs -> > 8 MiB compressed,
    // > 21 MiB decompressed (> 2x ratio), every individual file <= 4.25 MiB (< 8 MiB).
    const CSV_BYTES: usize = 3_500_000;
    let pdf1 = incompressible_pdf_bytes(4_456_448, 401);
    let pdf2 = incompressible_pdf_bytes(4_456_448, 402);
    let csv1 = compressible_csv_bytes(CSV_BYTES, "q1");
    let csv2 = compressible_csv_bytes(CSV_BYTES, "q2");
    let csv3 = compressible_csv_bytes(CSV_BYTES, "q3");
    let csv4 = compressible_csv_bytes(CSV_BYTES, "q4");
    let payload_total = pdf1.len() + pdf2.len() + csv1.len() + csv2.len() + csv3.len() + csv4.len();

    let dump = gzip_bytes(
        &serde_json::to_vec(&json!([
            {
                "model": "core.folder",
                "pk": "aaaaaaaa-0000-4000-8000-000000000301",
                "fields": { "name": "Compressible Backup Program" }
            }
        ]))
        .unwrap(),
    );
    let ciso_archive = build_tar_gz(&[
        ("backup.json.gz", &dump),
        ("attachments/evidence-revisions/ev1_v1_part1.pdf", &pdf1),
        ("attachments/evidence-revisions/ev2_v1_part2.pdf", &pdf2),
        ("attachments/evidence-revisions/ev3_v1_q1.csv", &csv1),
        ("attachments/evidence-revisions/ev4_v1_q2.csv", &csv2),
        ("attachments/evidence-revisions/ev5_v1_q3.csv", &csv3),
        ("attachments/evidence-revisions/ev6_v1_q4.csv", &csv4),
    ]);
    assert!(
        ciso_archive.len() > MAX_ARCHIVE_UPLOAD_BYTES,
        "expected compressed archive > 8 MiB, got {} bytes",
        ciso_archive.len()
    );
    assert!(
        payload_total > ciso_archive.len() * 2,
        "expected > 2x expansion ratio: decompressed {payload_total} vs compressed {}",
        ciso_archive.len()
    );

    let dir = tempfile::tempdir().unwrap();
    let ciso_path = dir.path().join("compressible-ciso.tar.gz");
    std::fs::write(&ciso_path, &ciso_archive).unwrap();

    let parsed_ciso = parse_ciso_backup_file(&ciso_path).unwrap();
    assert_eq!(
        parsed_ciso.archive_digest,
        crate::evidence_store::sha256(&ciso_archive)
    );
    assert_eq!(
        parsed_ciso.source_workspace_name.as_deref(),
        Some("Compressible Backup Program")
    );
    assert_eq!(parsed_ciso.attachments_by_path.len(), 6);
    for (name, expected_len) in [
        (
            "attachments/evidence-revisions/ev1_v1_part1.pdf",
            pdf1.len(),
        ),
        (
            "attachments/evidence-revisions/ev2_v1_part2.pdf",
            pdf2.len(),
        ),
        ("attachments/evidence-revisions/ev3_v1_q1.csv", csv1.len()),
        ("attachments/evidence-revisions/ev4_v1_q2.csv", csv2.len()),
        ("attachments/evidence-revisions/ev5_v1_q3.csv", csv3.len()),
        ("attachments/evidence-revisions/ev6_v1_q4.csv", csv4.len()),
    ] {
        let attachment = parsed_ciso.attachments_by_path.get(name).unwrap();
        assert!(matches!(
            &attachment.payload,
            AttachmentPayload::Bytes(bytes) if bytes.len() == expected_len
        ));
    }

    // A <= 8 MiB compressed archive whose decompressed tar exceeds 16 MiB still fails the
    // single-request parser (`MAX_ARCHIVE_TAR_BYTES`) while succeeding via the staged file parser.
    let csv5 = compressible_csv_bytes(CSV_BYTES, "q5");
    let compact_archive = build_tar_gz(&[
        ("backup.json.gz", &dump),
        ("attachments/evidence-revisions/ev1_v1_q1.csv", &csv1),
        ("attachments/evidence-revisions/ev2_v1_q2.csv", &csv2),
        ("attachments/evidence-revisions/ev3_v1_q3.csv", &csv3),
        ("attachments/evidence-revisions/ev4_v1_q4.csv", &csv4),
        ("attachments/evidence-revisions/ev5_v1_q5.csv", &csv5),
    ]);
    assert!(compact_archive.len() < MAX_ARCHIVE_UPLOAD_BYTES);
    assert!(csv1.len() * 5 > MAX_ARCHIVE_TAR_BYTES);
    assert_eq!(
        parse_ciso_backup_archive(&compact_archive).unwrap_err(),
        ArchiveError::TooLarge
    );
    let compact_path = dir.path().join("compact-compressible.tar.gz");
    std::fs::write(&compact_path, &compact_archive).unwrap();
    let parsed_compact = parse_ciso_backup_file(&compact_path).unwrap();
    assert_eq!(parsed_compact.attachments_by_path.len(), 5);

    // Same > 8 MiB compressed, > 2x expansion ratio scenario for a staged Drata `.tar.gz` bundle.
    let drata_json = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "sourcePlatform": "drata",
        "apiVersion": "v2",
        "workspace": { "id": 101, "name": "Compressible Drata Org" }
    }))
    .unwrap();
    let drata_archive = build_tar_gz(&[
        (DRATA_SNAPSHOT_JSON_NAME, &drata_json),
        ("files/evidence/1/1_v1_part1.pdf", &pdf1),
        ("files/evidence/2/2_v1_part2.pdf", &pdf2),
        ("files/evidence/3/3_v1_q1.csv", &csv1),
        ("files/evidence/4/4_v1_q2.csv", &csv2),
        ("files/evidence/5/5_v1_q3.csv", &csv3),
        ("files/evidence/6/6_v1_q4.csv", &csv4),
    ]);
    assert!(drata_archive.len() > MAX_ARCHIVE_UPLOAD_BYTES);
    assert!(payload_total > drata_archive.len() * 2);
    let drata_path = dir.path().join("compressible-drata.tar.gz");
    std::fs::write(&drata_path, &drata_archive).unwrap();
    let parsed_drata = parse_drata_snapshot_file(&drata_path).unwrap();
    assert_eq!(
        parsed_drata.archive_digest,
        crate::evidence_store::sha256(&drata_archive)
    );
    assert_eq!(parsed_drata.bundled_files.len(), 6);
}

#[test]
fn staged_parser_rejects_gzip_bombs_exceeding_per_entry_bounds() {
    use super::{
        archive::parse_ciso_backup_file,
        constants::{
            ENTRY_PATH_BYTES_MAX, HELD_BYTES_FLOOR, HELD_BYTES_PER_PATH_PART,
            MAX_BACKUP_JSON_BYTES, MAX_MANIFEST_BYTES,
        },
        drata_snapshot::{DRATA_SNAPSHOT_JSON_NAME, parse_drata_snapshot_file},
        test_support::build_tar_gz,
    };

    let dir = tempfile::tempdir().unwrap();
    let valid_dump = gzip_bytes(b"[]");

    // 1. CISO `backup.json.gz` expanding past `MAX_BACKUP_JSON_BYTES`.
    let mut oversized_backup_json = Vec::with_capacity(MAX_BACKUP_JSON_BYTES + 4096);
    oversized_backup_json.push(b'[');
    oversized_backup_json.resize(MAX_BACKUP_JSON_BYTES + 4095, b' ');
    oversized_backup_json.push(b']');
    let backup_json_gz = gzip_bytes(&oversized_backup_json);
    let backup_json_bomb = build_tar_gz(&[("backup.json.gz", &backup_json_gz)]);
    let backup_json_path = dir.path().join("ciso-backup-json-bomb.tar.gz");
    std::fs::write(&backup_json_path, &backup_json_bomb).unwrap();
    assert_eq!(
        parse_ciso_backup_file(&backup_json_path).unwrap_err(),
        ArchiveError::TooLarge
    );

    // 2. CISO `backup-manifest.jsonl` exceeding `MAX_MANIFEST_BYTES`.
    let oversized_manifest = vec![b'\n'; MAX_MANIFEST_BYTES + 4096];
    let manifest_bomb = build_tar_gz(&[
        ("backup.json.gz", &valid_dump),
        ("backup-manifest.jsonl", &oversized_manifest),
    ]);
    let manifest_path = dir.path().join("ciso-manifest-bomb.tar.gz");
    std::fs::write(&manifest_path, &manifest_bomb).unwrap();
    assert_eq!(
        parse_ciso_backup_file(&manifest_path).unwrap_err(),
        ArchiveError::TooLarge
    );

    // 3. CISO single tar entry gzip bomb expanding past `MAX_ARCHIVE_TAR_BYTES`.
    let giant_entry = vec![b'A'; MAX_ARCHIVE_TAR_BYTES + 4096];
    let ciso_entry_bomb = build_tar_gz(&[
        ("backup.json.gz", &valid_dump),
        (
            "attachments/evidence-revisions/ev1_v1_bomb.txt",
            &giant_entry,
        ),
    ]);
    let ciso_entry_path = dir.path().join("ciso-entry-bomb.tar.gz");
    std::fs::write(&ciso_entry_path, &ciso_entry_bomb).unwrap();
    assert_eq!(
        parse_ciso_backup_file(&ciso_entry_path).unwrap_err(),
        ArchiveError::TooLarge
    );

    // 4. CISO raw gzip bomb (zeros exceeding `MAX_ARCHIVE_TAR_BYTES`).
    let zeros = vec![0_u8; MAX_ARCHIVE_TAR_BYTES + 4096];
    let raw_bomb = gzip_bytes(&zeros);
    let raw_bomb_path = dir.path().join("raw-bomb.tar.gz");
    std::fs::write(&raw_bomb_path, &raw_bomb).unwrap();
    assert_eq!(
        parse_ciso_backup_file(&raw_bomb_path).unwrap_err(),
        ArchiveError::TooLarge
    );

    // 5. Drata `drata-snapshot.json` exceeding `MAX_BACKUP_JSON_BYTES`.
    let mut oversized_drata_json = Vec::with_capacity(MAX_BACKUP_JSON_BYTES + 4096);
    oversized_drata_json.push(b'{');
    oversized_drata_json.resize(MAX_BACKUP_JSON_BYTES + 4095, b' ');
    oversized_drata_json.push(b'}');
    let drata_json_bomb = build_tar_gz(&[(DRATA_SNAPSHOT_JSON_NAME, &oversized_drata_json)]);
    let drata_json_path = dir.path().join("drata-json-bomb.tar.gz");
    std::fs::write(&drata_json_path, &drata_json_bomb).unwrap();
    assert_eq!(
        parse_drata_snapshot_file(&drata_json_path).unwrap_err(),
        ArchiveError::TooLarge
    );

    // 6. Drata single tar entry gzip bomb expanding past `MAX_ARCHIVE_TAR_BYTES`.
    let valid_drata_json = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "sourcePlatform": "drata",
        "apiVersion": "v2",
        "workspace": { "id": 101 }
    }))
    .unwrap();
    let drata_entry_bomb = build_tar_gz(&[
        (DRATA_SNAPSHOT_JSON_NAME, &valid_drata_json),
        ("files/evidence/1/bomb.pdf", &giant_entry),
    ]);
    let drata_entry_path = dir.path().join("drata-entry-bomb.tar.gz");
    std::fs::write(&drata_entry_path, &drata_entry_bomb).unwrap();
    assert_eq!(
        parse_drata_snapshot_file(&drata_entry_path).unwrap_err(),
        ArchiveError::TooLarge
    );

    // Entries that are each allowed, but together more than one archive may hold.
    let entry = vec![0_u8; crate::evidence_store::MAX_OBJECT_BYTES];
    let count = usize::try_from(HELD_BYTES_FLOOR).unwrap() / entry.len() + 1;
    let names: Vec<String> = (0..count).map(|n| format!("files/{n}.txt")).collect();
    let entries: Vec<(&str, &[u8])> = names
        .iter()
        .map(|name| (name.as_str(), entry.as_slice()))
        .collect();
    let together_path = dir.path().join("together.tar.gz");
    std::fs::write(&together_path, build_tar_gz(&entries)).unwrap();
    assert_eq!(
        parse_ciso_backup_file(&together_path).unwrap_err(),
        ArchiveError::TooLarge
    );
    assert_eq!(
        parse_drata_snapshot_file(&together_path).unwrap_err(),
        ArchiveError::TooLarge
    );

    // Names count like content: one that is too long is refused, and so are more empty files than
    // one archive may hold.
    let long_name = format!("{}f", "a/".repeat(ENTRY_PATH_BYTES_MAX / 2));
    let long_name_path = dir.path().join("long-name.tar.gz");
    std::fs::write(&long_name_path, build_tar_gz(&[(&long_name, b"")])).unwrap();
    let refused = ArchiveError::Invalid("archive entry path is too long");
    assert_eq!(
        parse_ciso_backup_file(&long_name_path).unwrap_err(),
        refused
    );
    assert_eq!(
        parse_drata_snapshot_file(&long_name_path).unwrap_err(),
        refused
    );
    let in_parts = &long_name[2..];
    let held = ENTRY_PATH_BYTES_MAX / 2 * usize::try_from(HELD_BYTES_PER_PATH_PART).unwrap();
    let count = usize::try_from(HELD_BYTES_FLOOR).unwrap() / held;
    let empty_path = dir.path().join("empty-files.tar.gz");
    std::fs::write(
        &empty_path,
        build_tar_gz(&vec![(in_parts, b"".as_slice()); count]),
    )
    .unwrap();
    assert_eq!(
        parse_ciso_backup_file(&empty_path).unwrap_err(),
        ArchiveError::TooLarge
    );

    // 7. Drata raw gzip bomb (zeros exceeding `MAX_ARCHIVE_TAR_BYTES`).
    assert_eq!(
        parse_drata_snapshot_file(&raw_bomb_path).unwrap_err(),
        ArchiveError::TooLarge
    );
}

#[test]
fn staged_file_parser_bounds_read_and_digest_to_expected_bytes_when_trailing_bytes_appended() {
    use std::fs::{File, OpenOptions};

    use super::{
        drata_snapshot::DRATA_SNAPSHOT_JSON_NAME, routes::parse_staged_file,
        test_support::build_tar_gz, types::MigrationSourcePlatform,
    };

    let dir = tempfile::tempdir().unwrap();
    let trailing = b"\xde\xad\xbe\xefconcurrently-appended-trailing-chunk";

    // 1. CISO Assistant `.tar.gz`: trailing bytes appended after open must not be hashed.
    let dump = gzip_bytes(
        &serde_json::to_vec(&json!([
            {
                "model": "core.folder",
                "pk": "aaaaaaaa-0000-4000-8000-000000000306",
                "fields": { "name": "Bounded Staged Read" }
            }
        ]))
        .unwrap(),
    );
    let ciso_archive = build_tar_gz(&[("backup.json.gz", &dump)]);
    let ciso_path = dir.path().join("staged-ciso.part");
    std::fs::write(&ciso_path, &ciso_archive).unwrap();
    let ciso_file = File::open(&ciso_path).unwrap();
    OpenOptions::new()
        .append(true)
        .open(&ciso_path)
        .unwrap()
        .write_all(trailing)
        .unwrap();
    let parsed_ciso = parse_staged_file(
        ciso_file,
        ciso_archive.len() as u64,
        MigrationSourcePlatform::CisoAssistant,
    )
    .unwrap();
    assert_eq!(
        parsed_ciso.archive_digest(),
        crate::evidence_store::sha256(&ciso_archive).as_str()
    );

    // 2. Drata `.tar.gz`: trailing bytes appended after open must not be hashed.
    let drata_json = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "sourcePlatform": "drata",
        "apiVersion": "v2",
        "workspace": { "id": 101, "name": "Bounded Drata" }
    }))
    .unwrap();
    let drata_archive = build_tar_gz(&[(DRATA_SNAPSHOT_JSON_NAME, &drata_json)]);
    let drata_tar_path = dir.path().join("staged-drata-tar.part");
    std::fs::write(&drata_tar_path, &drata_archive).unwrap();
    let drata_tar_file = File::open(&drata_tar_path).unwrap();
    OpenOptions::new()
        .append(true)
        .open(&drata_tar_path)
        .unwrap()
        .write_all(trailing)
        .unwrap();
    let parsed_drata_tar = parse_staged_file(
        drata_tar_file,
        drata_archive.len() as u64,
        MigrationSourcePlatform::Drata,
    )
    .unwrap();
    assert_eq!(
        parsed_drata_tar.archive_digest(),
        crate::evidence_store::sha256(&drata_archive).as_str()
    );

    // 3. Drata standalone `.json`: trailing garbage appended after open must not break JSON parse
    // or alter `archiveDigest`.
    let drata_json_path = dir.path().join("staged-drata-json.part");
    std::fs::write(&drata_json_path, &drata_json).unwrap();
    let drata_json_file = File::open(&drata_json_path).unwrap();
    OpenOptions::new()
        .append(true)
        .open(&drata_json_path)
        .unwrap()
        .write_all(trailing)
        .unwrap();
    let parsed_drata_json = parse_staged_file(
        drata_json_file,
        drata_json.len() as u64,
        MigrationSourcePlatform::Drata,
    )
    .unwrap();
    assert_eq!(
        parsed_drata_json.archive_digest(),
        crate::evidence_store::sha256(&drata_json).as_str()
    );
}

#[test]
fn drata_reader_retries_interrupted_reads_via_shared_archive_helpers() {
    use std::io::{self, Read};

    use super::{
        drata_snapshot::{DRATA_SNAPSHOT_JSON_NAME, parse_drata_snapshot_reader},
        test_support::build_tar_gz,
    };

    struct InterruptingReader<'a> {
        bytes: &'a [u8],
        pos: usize,
        interrupt_next: bool,
    }

    impl Read for InterruptingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.interrupt_next {
                self.interrupt_next = false;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
            }
            if self.pos >= self.bytes.len() {
                return Ok(0);
            }
            self.interrupt_next = true;
            let n = buf.len().min(self.bytes.len() - self.pos).min(1);
            buf[..n].copy_from_slice(&self.bytes[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let drata_json = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "sourcePlatform": "drata",
        "apiVersion": "v2",
        "workspace": { "id": 101, "name": "Interrupted Read Test" }
    }))
    .unwrap();
    let drata_bundle = build_tar_gz(&[(DRATA_SNAPSHOT_JSON_NAME, &drata_json)]);

    let parsed_tar = parse_drata_snapshot_reader(
        InterruptingReader {
            bytes: &drata_bundle,
            pos: 0,
            interrupt_next: true,
        },
        drata_bundle.len() as u64,
    )
    .unwrap();
    assert_eq!(
        parsed_tar.archive_digest,
        crate::evidence_store::sha256(&drata_bundle)
    );

    let parsed_json = parse_drata_snapshot_reader(
        InterruptingReader {
            bytes: &drata_json,
            pos: 0,
            interrupt_next: true,
        },
        drata_json.len() as u64,
    )
    .unwrap();
    assert_eq!(
        parsed_json.archive_digest,
        crate::evidence_store::sha256(&drata_json)
    );
}
