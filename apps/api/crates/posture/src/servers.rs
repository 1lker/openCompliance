//! The instance metadata service of virtual servers.

/// How the metadata service of an EC2 instance answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataAccess {
    Off,
    /// Only with a session token (IMDSv2).
    TokensRequired,
    /// Also without a token (IMDSv1).
    TokensOptional,
}

/// Reads the endpoint and token settings. None when they do not settle it.
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceMetadataOptionsResponse.html
pub fn metadata_access(endpoint: Option<&str>, tokens: Option<&str>) -> Option<MetadataAccess> {
    match (endpoint, tokens) {
        (Some("disabled"), _) => Some(MetadataAccess::Off),
        (Some("enabled"), Some("required")) => Some(MetadataAccess::TokensRequired),
        (Some("enabled"), Some("optional")) => Some(MetadataAccess::TokensOptional),
        _ => None,
    }
}
