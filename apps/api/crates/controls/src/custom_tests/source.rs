//! What a custom test can judge: the kinds of resource the connectors list in the asset
//! inventory, and the workspace's people, with the facts held about each. A fact the source did
//! not report is unknown, never false, so a test can say that it could not decide.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{connector_contract::Provider, people_list};

/// A kind of resource one connector lists.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomTestSource)]
pub enum Source {
    GithubRepositories,
    GoogleWorkspaceAccounts,
    AwsEc2Instances,
    AwsRdsInstances,
    AwsRdsClusters,
    AwsS3Buckets,
    AwsLambdaFunctions,
    AwsEksClusters,
    IntuneDevices,
    JamfProDevices,
    JumpcloudDevices,
    KandjiDevices,
    FleetDevices,
    RipplingDevices,
    /// The people of the workspace's source of people: its HR systems, its directory, or the list a
    /// member confirmed.
    People,
}

/// Every source, in the order the form offers them.
pub const SOURCES: [Source; 15] = [
    Source::People,
    Source::GithubRepositories,
    Source::GoogleWorkspaceAccounts,
    Source::AwsS3Buckets,
    Source::AwsEc2Instances,
    Source::AwsRdsInstances,
    Source::AwsRdsClusters,
    Source::AwsLambdaFunctions,
    Source::AwsEksClusters,
    Source::IntuneDevices,
    Source::JamfProDevices,
    Source::JumpcloudDevices,
    Source::KandjiDevices,
    Source::FleetDevices,
    Source::RipplingDevices,
];

impl Source {
    pub fn provider(self) -> Provider {
        match self {
            Self::GithubRepositories => Provider::Github,
            Self::GoogleWorkspaceAccounts => Provider::GoogleWorkspace,
            Self::AwsEc2Instances
            | Self::AwsRdsInstances
            | Self::AwsRdsClusters
            | Self::AwsS3Buckets
            | Self::AwsLambdaFunctions
            | Self::AwsEksClusters => Provider::Aws,
            Self::IntuneDevices => Provider::Intune,
            Self::JamfProDevices => Provider::JamfPro,
            Self::JumpcloudDevices => Provider::Jumpcloud,
            Self::KandjiDevices => Provider::Kandji,
            Self::FleetDevices => Provider::Fleet,
            Self::RipplingDevices => Provider::Rippling,
            Self::People => people_list::PROVIDER,
        }
    }

    /// SQL: the provider of the source that `conditions` (a JSONB expression) name; NULL without
    /// conditions.
    pub fn provider_sql(conditions: &str) -> String {
        let cases: String = SOURCES
            .iter()
            .map(|source| {
                let name = serde_json::to_value(source).expect("a source has a name");
                format!(
                    "WHEN '{}' THEN '{}' ",
                    name.as_str().unwrap_or_default(),
                    source.provider().as_str()
                )
            })
            .collect();
        format!("CASE {conditions}->>'source' {cases}END")
    }

    /// The inventory's kind of asset.
    pub(super) fn kind(self) -> &'static str {
        match self {
            Self::GithubRepositories => "repository",
            Self::GoogleWorkspaceAccounts => "account",
            Self::People => "person",
            _ if self.service().is_some() => "system",
            _ => "device",
        }
    }

    /// The AWS service whose listing holds the resource, the last part of its inventory source.
    pub(super) fn service(self) -> Option<&'static str> {
        match self {
            Self::AwsEc2Instances => Some("EC2"),
            Self::AwsRdsInstances => Some("RDS"),
            Self::AwsRdsClusters => Some("RDS cluster"),
            Self::AwsS3Buckets => Some("S3"),
            Self::AwsLambdaFunctions => Some("Lambda"),
            Self::AwsEksClusters => Some("EKS"),
            _ => None,
        }
    }

    /// Whether the inventory shows the provider's own ID for a resource the source gave no name. For
    /// a device it may also show the serial number, so the roster says whether it has a name.
    pub(super) fn may_lack_name(self) -> bool {
        matches!(self, Self::GoogleWorkspaceAccounts | Self::AwsEc2Instances)
    }

    /// What the resources are called in a receipt: one of them, and several.
    pub(super) fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::GithubRepositories => ("GitHub repository", "GitHub repositories"),
            Self::GoogleWorkspaceAccounts => {
                ("Google Workspace account", "Google Workspace accounts")
            }
            Self::AwsEc2Instances => ("Amazon EC2 instance", "Amazon EC2 instances"),
            Self::AwsRdsInstances => ("Amazon RDS database", "Amazon RDS databases"),
            Self::AwsRdsClusters => ("Amazon RDS cluster", "Amazon RDS clusters"),
            Self::AwsS3Buckets => ("Amazon S3 bucket", "Amazon S3 buckets"),
            Self::AwsLambdaFunctions => ("AWS Lambda function", "AWS Lambda functions"),
            Self::AwsEksClusters => ("Amazon EKS cluster", "Amazon EKS clusters"),
            Self::IntuneDevices => ("Microsoft Intune device", "Microsoft Intune devices"),
            Self::JamfProDevices => ("Jamf Pro device", "Jamf Pro devices"),
            Self::JumpcloudDevices => ("JumpCloud device", "JumpCloud devices"),
            Self::KandjiDevices => ("Kandji device", "Kandji devices"),
            Self::FleetDevices => ("Fleet device", "Fleet devices"),
            Self::RipplingDevices => ("Rippling device", "Rippling devices"),
            Self::People => ("person", "people"),
        }
    }

    /// What a record of this source can be matched to a record of another one by.
    pub fn match_keys(self) -> &'static [MatchKey] {
        match self {
            Self::People | Self::GoogleWorkspaceAccounts => &[MatchKey::Email],
            _ if self.kind() == "device" => &[MatchKey::SerialNumber, MatchKey::Name],
            _ => &[MatchKey::Name],
        }
    }

    /// The facts a condition on this source may read, in the order the form offers them.
    pub fn fields(self) -> Vec<Field> {
        if self == Self::People {
            return vec![Field::EmploymentStatus, Field::Department, Field::Email];
        }
        let own: &[Field] = match self {
            Self::GithubRepositories => &[Field::Visibility, Field::Archived],
            Self::GoogleWorkspaceAccounts => &[
                Field::TwoStepEnrolled,
                Field::TwoStepEnforced,
                Field::Suspended,
                Field::AccountType,
                Field::OrgUnit,
            ],
            // Rippling lists devices without their security settings.
            Self::RipplingDevices => &[Field::Platform],
            _ if self.service().is_some() => &[Field::Tag, Field::Region],
            _ => &[
                Field::DiskEncrypted,
                Field::OsVersion,
                Field::LastSeenDays,
                Field::Platform,
            ],
        };
        own.iter()
            .copied()
            .chain([
                Field::Name,
                Field::Owner,
                Field::ScopeEntry,
                Field::Classification,
            ])
            .collect()
    }
}

/// A fact about a resource. `owner`, `scope_entry` and `classification` are what a member
/// recorded in the asset inventory; the others come from the source.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomTestField)]
pub enum Field {
    Name,
    Owner,
    ScopeEntry,
    Classification,
    Visibility,
    Archived,
    AccountType,
    Suspended,
    TwoStepEnrolled,
    TwoStepEnforced,
    OrgUnit,
    Tag,
    Region,
    Platform,
    DiskEncrypted,
    OsVersion,
    /// Days since the device last checked in, counted at the collection.
    LastSeenDays,
    EmploymentStatus,
    Department,
    /// A person's work email.
    Email,
}

/// What tells that a record of one source and a record of another are about the same thing. Case
/// and spaces around it do not count, nor do doubled spaces, a final dot and how an accent is
/// encoded. An alias of an email address is another address.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomTestMatchKey)]
pub enum MatchKey {
    Email,
    Name,
    SerialNumber,
}

impl MatchKey {
    pub(super) fn text(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Name => "name",
            Self::SerialNumber => "serial number",
        }
    }
}

/// How a condition compares a fact.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomTestOperator)]
pub enum Operator {
    /// Ignores case.
    Is,
    IsNot,
    Contains,
    DoesNotContain,
    StartsWith,
    IsSet,
    IsNotSet,
    AtLeast,
    AtMost,
}

impl Operator {
    /// Whether the operator compares with a value.
    pub fn takes_value(self) -> bool {
        !matches!(self, Self::IsSet | Self::IsNotSet)
    }

    pub(super) fn text(self) -> &'static str {
        match self {
            Self::Is => "is",
            Self::IsNot => "is not",
            Self::Contains => "contains",
            Self::DoesNotContain => "does not contain",
            Self::StartsWith => "starts with",
            Self::IsSet => "is set",
            Self::IsNotSet => "is not set",
            Self::AtLeast => "is at least",
            Self::AtMost => "is at most",
        }
    }
}

/// What a condition's value has to look like.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomTestValueType)]
pub enum ValueType {
    /// `true` or `false`.
    YesNo,
    /// One of the field's options.
    Choice,
    Text,
    /// A whole number of zero or more.
    Days,
    /// Numbers joined by dots, such as `14.5`.
    Version,
    /// The field is only set or not set.
    None,
}

impl Field {
    pub fn value_type(self) -> ValueType {
        match self {
            Self::Archived
            | Self::Suspended
            | Self::TwoStepEnrolled
            | Self::TwoStepEnforced
            | Self::DiskEncrypted => ValueType::YesNo,
            Self::Visibility | Self::AccountType | Self::Platform | Self::EmploymentStatus => {
                ValueType::Choice
            }
            Self::Name
            | Self::Classification
            | Self::OrgUnit
            | Self::Tag
            | Self::Region
            | Self::Department
            | Self::Email => ValueType::Text,
            Self::LastSeenDays => ValueType::Days,
            Self::OsVersion => ValueType::Version,
            Self::Owner | Self::ScopeEntry => ValueType::None,
        }
    }

    pub fn operators(self) -> &'static [Operator] {
        use Operator::*;
        match self {
            Self::Tag => &[IsSet, IsNotSet, Is, IsNot],
            Self::Classification => &[IsSet, IsNotSet, Contains, DoesNotContain],
            _ => match self.value_type() {
                ValueType::YesNo => &[Is],
                ValueType::Choice => &[Is, IsNot],
                ValueType::Text => &[Is, IsNot, Contains, DoesNotContain, StartsWith],
                ValueType::Days => &[AtMost, AtLeast],
                ValueType::Version => &[AtLeast],
                ValueType::None => &[IsSet, IsNotSet],
            },
        }
    }

    /// The values a choice accepts.
    pub fn options(self) -> &'static [&'static str] {
        match self {
            Self::Visibility => &["private", "internal", "public"],
            Self::AccountType => &["administrator", "user"],
            Self::EmploymentStatus => &["active", "not_started", "leaver"],
            Self::Platform => &[
                "macos", "windows", "linux", "ios", "ipados", "android", "chromeos",
            ],
            _ => &[],
        }
    }

    pub(super) fn text(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Owner => "Owner in the asset inventory",
            Self::ScopeEntry => "Program scope in the asset inventory",
            Self::Classification => "Classification in the asset inventory",
            Self::Visibility => "Visibility",
            Self::Archived => "Archived",
            Self::AccountType => "Account type",
            Self::Suspended => "Suspended",
            Self::TwoStepEnrolled => "Enrolled in 2-Step Verification",
            Self::TwoStepEnforced => "2-Step Verification enforced",
            Self::OrgUnit => "Organizational unit",
            Self::Tag => "Tag",
            Self::Region => "Region",
            Self::Platform => "Platform",
            Self::DiskEncrypted => "Disk encrypted",
            Self::OsVersion => "Operating system version",
            Self::LastSeenDays => "Days since last check-in",
            Self::EmploymentStatus => "Employment status",
            Self::Department => "Department",
            Self::Email => "Work email",
        }
    }
}
