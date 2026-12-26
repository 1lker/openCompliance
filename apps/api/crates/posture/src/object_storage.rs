//! Public access to S3 buckets: Block Public Access, policies and ACL grants.

/// S3 predefined group URIs that represent public access (AllUsers or AuthenticatedUsers).
/// `LogDelivery` is intentionally excluded.
/// https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html#specifying-grantee
pub fn public_acl_group(uri: &str) -> Option<&'static str> {
    match uri.trim() {
        "http://acs.amazonaws.com/groups/global/AllUsers"
        | "https://acs.amazonaws.com/groups/global/AllUsers" => Some("AllUsers"),
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
        | "https://acs.amazonaws.com/groups/global/AuthenticatedUsers" => {
            Some("AuthenticatedUsers")
        }
        _ => None,
    }
}

/// S3 applies the most restrictive combination of account-level and bucket-level Block Public
/// Access settings: true at either level blocks public access, false at both levels leaves it
/// unblocked, and any unread side leaves the effective setting unknown unless the other side is
/// already true.
pub fn effective_block(account: Option<bool>, bucket: Option<bool>) -> Option<bool> {
    match (account, bucket) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

/// Whether a grant (a bucket policy or an ACL) really lets the public in: it is `public`, and the
/// Block Public Access setting that would override it (`RestrictPublicBuckets` for a policy,
/// `IgnorePublicAcls` for an ACL) is off. None when what is known does not settle it.
pub fn lets_public_in(public: Option<bool>, blocked: Option<bool>) -> Option<bool> {
    match (public, blocked) {
        (Some(false), _) | (_, Some(true)) => Some(false),
        (Some(true), Some(false)) => Some(true),
        _ => None,
    }
}

/// The public group a canned ACL lets in: `Some(None)` for one that lets in no such group, None
/// for an ACL that S3 does not document.
/// https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html#canned-acl
pub fn canned_acl_group(acl: &str) -> Option<Option<&'static str>> {
    match acl {
        "public-read" | "public-read-write" => Some(Some("AllUsers")),
        "authenticated-read" => Some(Some("AuthenticatedUsers")),
        "private"
        | "aws-exec-read"
        | "bucket-owner-read"
        | "bucket-owner-full-control"
        | "log-delivery-write" => Some(None),
        _ => None,
    }
}
