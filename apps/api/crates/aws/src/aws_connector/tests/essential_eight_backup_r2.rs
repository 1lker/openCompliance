//! Regression tests (r2) for AWS Backup Essential Eight review fixes:
//! - 281-1: vault resource policy Allow inspection, Deny Resource/NotResource validation,
//!   and vault-policy admin Deny enforcement under Compliance Vault Lock
//! - 281-2: per-selection resource coverage, trailing-* / wildcard ARN patterns, and real
//!   AWS Backup tag/condition selection shape (`resources: ["*"]`, `uses_tags_or_conditions: true`)
//! - 281-9: `backup:ListRecoveryPointsByBackupVault` excluded from backup read/restore actions
//! - 281-14: AVAILABLE air-gapped vault state, zero-rule plans under resilience, and
//!   cross-account AirGapped copy destination reporting InsufficientEvidence
//! - 281-15: newest restore job per protected resource type decides within interval

// ---------------------------------------------------------------------------
// 281-1 (P1): aws-backup-vault-access-controls
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 281-2 (P1): aws-backup-plan-coverage-and-jobs
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 281-9 (P1, Decision 3): SecurityAudit metadata listing must not be flagged
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 281-14 (P2): aws-backup-vault-security-and-resilience edge cases
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 281-15 (P2, Decision 7): newest restore job per resource type decides
// ---------------------------------------------------------------------------
