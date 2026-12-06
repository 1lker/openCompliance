//! The data at rest tests on hand-written provider responses.

use super::{
    CallError, CoverageReason, CoverageState, EU, Fake, FileSystem, Outcome, Page, US, evaluated,
    healthy, page, region_fact, rules, settled,
};

const UPLOADS: &str = "fs-0123456789abcdef0";
const PLAIN_FILE_SYSTEM: &str = "fs-0fedcba9876543210";

fn file_system(id: &str, name: Option<&str>, encrypted: Option<bool>) -> FileSystem {
    FileSystem {
        id: id.to_owned(),
        name: name.map(str::to_owned),
        encrypted,
    }
}

/// Every resource of a Region where each data at rest test passes.
pub(super) fn healthy_region(fake: &mut Fake, region: &str) {
    fake.file_systems.insert(
        (region.to_owned(), None),
        page(vec![file_system(
            UPLOADS,
            Some("shared-uploads"),
            Some(true),
        )]),
    );
}

/// The healthy account, except that each data at rest test finds one resource that fails.
pub(super) fn failing_account(fake: &mut Fake) {
    fake.file_systems.insert(
        (US.to_owned(), None),
        page(vec![file_system(PLAIN_FILE_SYSTEM, None, Some(false))]),
    );
}

/// Every read of the data at rest tests in `region` is denied.
pub(super) fn denied_region(fake: &mut Fake, region: &str) {
    fake.file_systems
        .insert((region.to_owned(), None), Err(CallError::Denied));
}

/// A file system that is not encrypted fails and is named, on the second page of its listing
/// too; a Region whose file systems are all encrypted says how many it read.
#[tokio::test]
async fn an_unencrypted_file_system_fails_and_names_it_on_any_page() {
    let mut fake = healthy();
    fake.file_systems.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![file_system(UPLOADS, Some("shared-uploads"), Some(true))],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.file_systems.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        page(vec![file_system(
            PLAIN_FILE_SYSTEM,
            Some("legacy-exports"),
            Some(false),
        )]),
    );
    assert_eq!(
        settled(&fake, rules::EFS_ENCRYPTED).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::EFS_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("file system fs-0fedcba9876543210 (legacy-exports) is not encrypted"),
        "{us}"
    );
    assert!(!us.contains(UPLOADS), "{us}");
    assert_eq!(
        region_fact(&evaluation, EU),
        "1 file system read; each is encrypted at rest."
    );
    assert!(evaluation.unread.is_empty());
}

/// A file system EFS said nothing about is a gap that names the call and the file system, and
/// a failure next to it stands; alone, it leaves the test unproven, never passed.
#[tokio::test]
async fn a_file_system_efs_said_nothing_about_is_a_gap_never_a_pass() {
    let mut fake = healthy();
    fake.file_systems.insert(
        (US.to_owned(), None),
        page(vec![
            file_system(PLAIN_FILE_SYSTEM, None, Some(false)),
            file_system(UPLOADS, None, None),
        ]),
    );
    assert_eq!(
        settled(&fake, rules::EFS_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::EFS_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains(
            "EFS DescribeFileSystems did not say whether the file system fs-0123456789abcdef0 is encrypted at rest."
        ),
        "{us}"
    );
    assert!(us.contains("fs-0fedcba9876543210 is not encrypted"), "{us}");
    assert_eq!(evaluation.unread, vec![US.to_owned()]);

    fake.file_systems.insert(
        (US.to_owned(), None),
        page(vec![file_system(UPLOADS, None, None)]),
    );
    assert_eq!(
        settled(&fake, rules::EFS_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
}

/// A Region with no file system passes and says so.
#[tokio::test]
async fn a_region_without_file_systems_passes() {
    let mut fake = healthy();
    fake.file_systems
        .insert((EU.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled(&fake, rules::EFS_ENCRYPTED).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::EFS_ENCRYPTED).await;
    assert_eq!(region_fact(&evaluation, EU), "No file system.");
}
