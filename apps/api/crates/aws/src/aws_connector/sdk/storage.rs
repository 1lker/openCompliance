//! The live reads of the data at rest tests, and the permission probes of those calls.

use aws_config::SdkConfig;
use aws_sdk_efs::operation::describe_file_systems::{
    DescribeFileSystemsOutput, builders::DescribeFileSystemsFluentBuilder,
};

use super::{PROBE_NAME, Session, classify, named, next_page};
use crate::aws_connector::source::{CallError, FileSystem, Page};

/// The harmless read that probes one action of the data at rest tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StorageProbe {
    FileSystems,
}

impl StorageProbe {
    pub(super) fn of(action: &str) -> Option<Self> {
        Some(match action {
            "elasticfilesystem:DescribeFileSystems" => Self::FileSystems,
            _ => return None,
        })
    }
}

/// One page of DescribeFileSystems. EFS sets its own page size, 100 file systems, and answers
/// NextMarker while more remain, so no page size is set.
/// https://docs.aws.amazon.com/efs/latest/ug/API_DescribeFileSystems.html
fn file_systems_page(
    client: &aws_sdk_efs::Client,
    token: Option<String>,
) -> DescribeFileSystemsFluentBuilder {
    client.describe_file_systems().set_marker(token)
}

/// The DescribeFileSystems probe: only a file system whose creation token is the probe name,
/// which no file system of the account is expected to carry, so a probe that is allowed lists
/// nothing.
fn file_systems_probe(client: &aws_sdk_efs::Client) -> DescribeFileSystemsFluentBuilder {
    client.describe_file_systems().creation_token(PROBE_NAME)
}

/// A file system as the listing gives it; one without its ID is unreadable.
fn listed_file_system(
    file_system: &aws_sdk_efs::types::FileSystemDescription,
) -> Result<FileSystem, CallError> {
    Ok(FileSystem {
        id: named(Some(file_system.file_system_id()))?,
        name: file_system
            .name()
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        encrypted: file_system.encrypted(),
    })
}

/// The file systems of one page of DescribeFileSystems.
fn file_systems_listing(output: &DescribeFileSystemsOutput) -> Result<Page<FileSystem>, CallError> {
    Ok(Page {
        items: output
            .file_systems()
            .iter()
            .map(listed_file_system)
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_marker()),
    })
}

/// One page of the file systems in the Region of `config`.
pub(super) async fn file_systems(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<FileSystem>, CallError> {
    let output = file_systems_page(&aws_sdk_efs::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    file_systems_listing(&output)
}

/// Probes one action. A listing reads only the probe name where the API takes one, and is
/// granted only by a success; a refusal means the permission is missing, and any other answer
/// proves nothing.
pub(super) async fn probe(
    session: &Session,
    probe: StorageProbe,
    region: &str,
) -> Result<(), CallError> {
    let config = session.regional(region);
    match probe {
        StorageProbe::FileSystems => file_systems_probe(&aws_sdk_efs::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
    }
}

#[cfg(test)]
mod tests {
    use aws_sdk_efs::types::{
        FileSystemDescription, FileSystemSize, LifeCycleState, PerformanceMode,
    };

    use super::{
        CallError, DescribeFileSystemsOutput, FileSystem, PROBE_NAME, StorageProbe,
        file_systems_listing, file_systems_page, file_systems_probe,
    };

    fn efs_client() -> aws_sdk_efs::Client {
        aws_sdk_efs::Client::from_conf(
            aws_sdk_efs::Config::builder()
                .behavior_version(aws_sdk_efs::config::BehaviorVersion::latest())
                .region(aws_sdk_efs::config::Region::new("us-east-1"))
                .build(),
        )
    }

    fn file_system(id: &str, name: Option<&str>, encrypted: Option<bool>) -> FileSystemDescription {
        FileSystemDescription::builder()
            .owner_id("111122223333")
            .creation_token("console-1")
            .file_system_id(id)
            .creation_time(aws_sdk_efs::primitives::DateTime::from_secs(0))
            .life_cycle_state(LifeCycleState::Available)
            .number_of_mount_targets(1)
            .size_in_bytes(FileSystemSize::builder().value(6144).build())
            .performance_mode(PerformanceMode::GeneralPurpose)
            .set_name(name.map(str::to_owned))
            .set_encrypted(encrypted)
            .set_tags(Some(Vec::new()))
            .build()
            .unwrap()
    }

    /// The listing passes the marker on and sets no page size; the probe asks only for the
    /// probe name's creation token.
    #[test]
    fn the_file_system_listing_pages_by_marker_and_the_probe_names_one_token() {
        let client = efs_client();
        let first = file_systems_page(&client, None);
        assert!(first.as_input().get_marker().is_none());
        assert!(first.as_input().get_max_items().is_none());
        let next = file_systems_page(&client, Some("page-2".to_owned()));
        assert_eq!(next.as_input().get_marker().as_deref(), Some("page-2"));
        let probe = file_systems_probe(&client);
        assert_eq!(
            probe.as_input().get_creation_token().as_deref(),
            Some(PROBE_NAME)
        );
        assert!(probe.as_input().get_file_system_id().is_none());
        assert_eq!(
            StorageProbe::of("elasticfilesystem:DescribeFileSystems"),
            Some(StorageProbe::FileSystems)
        );
    }

    /// A file system carries its ID, name and flag into the listing; a missing flag stays
    /// unknown, and a file system without its ID leaves the page unreadable.
    #[test]
    fn a_file_system_keeps_its_encryption_unknown_when_efs_did_not_say() {
        let output = DescribeFileSystemsOutput::builder()
            .file_systems(file_system(
                "fs-0123456789abcdef0",
                Some("uploads"),
                Some(true),
            ))
            .file_systems(file_system("fs-0fedcba9876543210", None, Some(false)))
            .file_systems(file_system("fs-00000000000000001", Some(""), None))
            .next_marker("page-2")
            .build();
        let page = file_systems_listing(&output).unwrap();
        assert_eq!(
            page.items,
            vec![
                FileSystem {
                    id: "fs-0123456789abcdef0".to_owned(),
                    name: Some("uploads".to_owned()),
                    encrypted: Some(true),
                },
                FileSystem {
                    id: "fs-0fedcba9876543210".to_owned(),
                    name: None,
                    encrypted: Some(false),
                },
                FileSystem {
                    id: "fs-00000000000000001".to_owned(),
                    name: None,
                    encrypted: None,
                },
            ]
        );
        assert_eq!(page.next.as_deref(), Some("page-2"));
        let last = DescribeFileSystemsOutput::builder().next_marker("").build();
        assert_eq!(file_systems_listing(&last).unwrap().next, None);
        let unnamed = DescribeFileSystemsOutput::builder()
            .file_systems(file_system("", None, Some(true)))
            .build();
        assert_eq!(file_systems_listing(&unnamed), Err(CallError::Unavailable));
    }
}
