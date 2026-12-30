//! The tests of the AWS connector that `oc check plan` also asks of infrastructure code, by the IDs
//! that the connector and the settings of a workspace know them by.

pub const BUCKETS_NOT_PUBLIC: &str = "aws-s3-buckets-not-public";
pub const NO_ADMIN_PORTS: &str = "aws-ec2-no-admin-ports-open";
pub const NO_HIGH_RISK_PORTS: &str = "aws-ec2-no-high-risk-ports-open";
pub const DATABASES_NOT_PUBLIC: &str = "aws-rds-not-public";
pub const DATABASES_ENCRYPTED: &str = "aws-rds-encrypted";
pub const DATABASES_BACKED_UP: &str = "aws-rds-backups-enabled";
pub const NO_FULL_ADMIN: &str = "aws-iam-no-full-admin-custom-policies";
pub const QUEUES_NOT_PUBLIC: &str = "aws-sqs-queue-policy-not-public";
pub const TOPICS_NOT_PUBLIC: &str = "aws-sns-topic-policy-not-public";
pub const METADATA_TOKENS: &str = "aws-ec2-imdsv2-required";
pub const VOLUMES_ENCRYPTED: &str = "aws-ec2-ebs-volumes-encrypted";
pub const FILE_SYSTEMS_ENCRYPTED: &str = "aws-efs-encrypted";
pub const KEYS_ROTATE: &str = "aws-kms-key-rotation-enabled";
pub const DISTRIBUTIONS_HTTPS: &str = "aws-cloudfront-https-only";
pub const FUNCTION_URLS_SIGNED_IN: &str = "aws-lambda-function-url-auth";

pub const ALL: [&str; 15] = [
    BUCKETS_NOT_PUBLIC,
    NO_ADMIN_PORTS,
    NO_HIGH_RISK_PORTS,
    DATABASES_NOT_PUBLIC,
    DATABASES_ENCRYPTED,
    DATABASES_BACKED_UP,
    NO_FULL_ADMIN,
    QUEUES_NOT_PUBLIC,
    TOPICS_NOT_PUBLIC,
    METADATA_TOKENS,
    VOLUMES_ENCRYPTED,
    FILE_SYSTEMS_ENCRYPTED,
    KEYS_ROTATE,
    DISTRIBUTIONS_HTTPS,
    FUNCTION_URLS_SIGNED_IN,
];
