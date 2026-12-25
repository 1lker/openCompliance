/** The most characters an added account's name may have (`NAME_MAX` in the AWS crate's `accounts.rs`). */
export const ACCOUNT_NAME_MAX = 80;

/** A synthetic role ARN in the shape the form expects. */
export const ROLE_ARN_EXAMPLE = "arn:aws:iam::123456789012:role/OpenComplianceReadOnly";

/** The most accounts a workspace adds beside its first one (`ADDED_ACCOUNTS_MAX` in the AWS crate's `accounts.rs`). */
export const ADDED_ACCOUNTS_MAX = 20;

/** The most characters of a role name with its path (`ROLE_NAME_MAX` in the AWS crate's `organization.rs`). */
export const ROLE_NAME_MAX = 576;

/** A synthetic role name in the shape the form expects. */
export const ROLE_NAME_EXAMPLE = "OpenComplianceReadOnly";
