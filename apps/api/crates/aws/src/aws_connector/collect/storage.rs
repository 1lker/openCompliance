//! The tests that find data stored without encryption at rest, per selected Region. Each reads
//! its listings of a Region to their last page by the run's deadline, and judges every resource
//! a listing returns. A resource whose encryption the service did not report, or reported with a
//! value its API reference does not document, is a gap that names the call and the resource,
//! never a pass.

use tokio::time::Instant;

use super::{Evaluation, Gap, RegionVerdict, all_pages, by, rds::counted, regional};
use crate::aws_connector::source::{CallError, FileSystem, Source};

const FILE_SYSTEMS_CALL: &str = "EFS DescribeFileSystems";

/// What one Region's reads found for one test: one sentence for each resource that fails, the
/// reads that left a gap, and whether any read answered.
#[derive(Default)]
struct Found {
    failures: Vec<String>,
    gaps: Vec<Gap>,
    read: bool,
}

impl Found {
    /// The items of a listing read to its last page; a listing that failed is a gap that names
    /// the call.
    fn listed<T>(&mut self, call: &str, listing: Result<Vec<T>, CallError>) -> Vec<T> {
        match listing {
            Ok(items) => {
                self.read = true;
                items
            }
            Err(error) => {
                self.gaps.push(Gap::call(call, error));
                Vec::new()
            }
        }
    }

    /// A resource the call said nothing about, or something the test cannot read.
    fn unread(&mut self, call: &str, detail: String) {
        self.gaps.push(Gap::unreadable_for(call, detail));
    }

    /// The Region's verdict: each failure stands next to any gap, and a gap is never a pass.
    fn verdict(self, passes: String) -> RegionVerdict {
        if self.failures.is_empty() && self.gaps.is_empty() {
            RegionVerdict::Pass(passes)
        } else {
            RegionVerdict::Findings {
                failures: self.failures,
                unproven: Vec::new(),
                read: self.read,
                gaps: self.gaps,
            }
        }
    }
}

/// What a Region that passes says: how many resources were read and that each is encrypted.
fn all_encrypted(count: usize, noun: &str) -> String {
    if count == 0 {
        format!("No {noun}.")
    } else {
        format!("{} read; each is encrypted at rest.", counted(count, noun))
    }
}

/// A file system in evidence text: its ID, and its name when it has one.
fn file_system(listed: &FileSystem) -> String {
    match listed.name.as_deref().filter(|name| !name.is_empty()) {
        Some(name) => format!("file system {} ({name})", listed.id),
        None => format!("file system {}", listed.id),
    }
}

/// `aws-efs-encrypted`: the `Encrypted` flag of every EFS file system the account owns, in
/// every selected Region (Security Hub CSPM EFS.1 and EFS.8).
/// https://docs.aws.amazon.com/efs/latest/ug/API_DescribeFileSystems.html
pub(crate) async fn file_systems_encrypted<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut found = Found::default();
        let listing = by(
            deadline,
            all_pages(|token| source.file_systems(region, token)),
        )
        .await;
        let file_systems = found.listed(FILE_SYSTEMS_CALL, listing);
        for listed in &file_systems {
            let name = file_system(listed);
            match listed.encrypted {
                Some(true) => {}
                Some(false) => found
                    .failures
                    .push(format!("The {name} is not encrypted at rest.")),
                None => found.unread(
                    FILE_SYSTEMS_CALL,
                    format!(
                        "{FILE_SYSTEMS_CALL} did not say whether the {name} is encrypted at rest."
                    ),
                ),
            }
        }
        let passes = all_encrypted(file_systems.len(), "file system");
        verdicts.push((region.clone(), found.verdict(passes)));
    }
    regional(
        "EFS file systems",
        "Amazon EFS DescribeFileSystems",
        verdicts,
    )
}
