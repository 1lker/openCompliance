import type { components } from "../generated/schema";

/**
 * Shared identifier, text, and request-body limits published by the API in
 * `apps/web/openapi.json` under `x-api-limits` (`apps/api/crates/core/src/limits.rs`).
 */
export const API_LIMITS = {
  idMax: 64,
  titleMax: 160,
  textMax: 2000,
  reviewMessageMax: 1000,
  externalCodeMax: 64,
  emailMax: 254,
  bodyLimit1k: 1024,
  bodyLimit2k: 2048,
  bodyLimit8k: 8192,
  bodyLimit16k: 16384,
  bodyLimit: 32768,
  bodyLimit64k: 65536,
  bodyLimit256k: 262144,
  bodyLimit2m: 2097152,
  bodyLimit3m: 3145728,
} as const satisfies components["schemas"]["ApiLimits"];

/** Longest workspace, member, or request identifier accepted by `valid_id`, in bytes (`x-api-limits.idMax`). */
export const ID_MAX = API_LIMITS.idMax;
/** Longest short record title or display name, in characters (`x-api-limits.titleMax`). */
export const TITLE_MAX = API_LIMITS.titleMax;
/** Longest narrative text field (objective, scope, rationale, follow-up, note), in characters (`x-api-limits.textMax`). */
export const TEXT_MAX = API_LIMITS.textMax;
/** Longest optional external identifier or reference code, in characters (`x-api-limits.externalCodeMax`). */
export const EXTERNAL_CODE_MAX = API_LIMITS.externalCodeMax;
/** Longest contact email address, in characters (`x-api-limits.emailMax`, RFC 5321). */
export const EMAIL_MAX = API_LIMITS.emailMax;

/** Request body limit (1 KiB) for session, sign-in, OIDC start, and minimal action payloads (`x-api-limits.bodyLimit1k`). */
export const BODY_LIMIT_1K = API_LIMITS.bodyLimit1k;
/** Request body limit (2 KiB) for compact action and schedule payloads (`x-api-limits.bodyLimit2k`). */
export const BODY_LIMIT_2K = API_LIMITS.bodyLimit2k;
/** Request body limit (8 KiB) for connector OAuth completion and domain requests (`x-api-limits.bodyLimit8k`). */
export const BODY_LIMIT_8K = API_LIMITS.bodyLimit8k;
/** Request body limit (16 KiB) for review, comment, follow-up, and trust-center payloads (`x-api-limits.bodyLimit16k`). */
export const BODY_LIMIT_16K = API_LIMITS.bodyLimit16k;
/** Standard JSON request body limit (32 KiB) for record creates and updates (`x-api-limits.bodyLimit`). */
export const BODY_LIMIT = API_LIMITS.bodyLimit;
/** Request body limit (64 KiB) for larger register writes (`x-api-limits.bodyLimit64k`). */
export const BODY_LIMIT_64K = API_LIMITS.bodyLimit64k;
/** Request body limit (256 KiB) for long-form document writes (`x-api-limits.bodyLimit256k`). */
export const BODY_LIMIT_256K = API_LIMITS.bodyLimit256k;
/** Request body limit (2 MiB) for custom framework pack and default control/change CSV imports (`x-api-limits.bodyLimit2m`). */
export const BODY_LIMIT_2M = API_LIMITS.bodyLimit2m;
/** Request body limit (3 MiB) for applicability statement snapshots (`x-api-limits.bodyLimit3m`). */
export const BODY_LIMIT_3M = API_LIMITS.bodyLimit3m;
/** Default control and change CSV import byte limit (`x-api-limits.bodyLimit2m`, `limits::BODY_LIMIT_2M`). */
export const CONTROL_IMPORT_MAX_BYTES = BODY_LIMIT_2M;

// --- OpenAPI schema property `maxLength` / `maxItems` limits (`apps/web/openapi.json`) ---

/** Longest OIDC subject accepted by `AddMember.oidcSubject`, in bytes (`openapi.json` `maxLength: 255`). */
export const OIDC_SUBJECT_MAX_BYTES = 255;
/** Longest framework edition accepted by `AttachFrameworkReference.edition`, in characters (`openapi.json` `maxLength: 32`). */
export const FRAMEWORK_EDITION_MAX = 32;
/** Longest program scope entry name, in characters (`CreateScopeEntry.name` `maxLength: 120`, `apps/api/crates/controls/src/control_register/program_scope.rs:28` `NAME_LIMIT`). */
export const SCOPE_NAME_MAX = 120;

/** Longest responsibility name, in characters (`apps/api/crates/controls/src/control_register/responsibilities.rs` `NAME_MAX`). */
export const RESPONSIBILITY_NAME_MAX = 120;
/** Longest program scope description, in characters (`CreateScopeEntry.description` `maxLength: 1000`, `apps/api/crates/controls/src/control_register/program_scope.rs:29` `DESCRIPTION_LIMIT`). */
export const SCOPE_DESCRIPTION_MAX = 1000;
/** Longest long-form DPIA or policy body, in characters (`RecordDpia.*.maxLength: 16000`, `apps/api/crates/controls/src/control_register/policies.rs:32` `CONTENT_MAX`). */
export const LONG_CONTENT_MAX = 16_000;
/** Maximum linked records in one register form or period preview batch (`PeriodPreviewRequest.records` / `AttachGitHubWindowSample.samples` `maxItems: 50`). */
export const SELECTION_LIST_MAX = 50;
/** Longest recovery target or result, in minutes: ten years (`apps/api/crates/core/src/limits.rs` `RECOVERY_MINUTES_MAX`). */
export const RECOVERY_MINUTES_MAX = 5_256_000;
/** Most records one audit engagement pins (`apps/api/crates/audit/src/audit_engagement.rs` `MAX_ENGAGEMENT_RECORDS`). */
export const ENGAGEMENT_RECORDS_MAX = 300;
/** Maximum linked items per record (scope entries, framework citations, vulnerability references; `openapi.json` `maxItems: 30`). */
export const LINKED_ITEMS_MAX = 30;

// --- API Rust constants not yet mirrored in `openapi.json` `x-api-limits` / `maxLength` ---

/** Longest vulnerability scanner name, in characters (`apps/api/crates/controls/src/vulnerabilities/constants.rs:43` `SCANNER_NAME_MAX = program_scope::NAME_LIMIT`). */
export const SCANNER_NAME_MAX = SCOPE_NAME_MAX;
/** Per-control Prowler report byte limit (`apps/api/crates/controls/src/control_register/prowler/report.rs` `MAX_REPORT_BYTES = 256 * 1024`). */
export const PROWLER_MAX_REPORT_BYTES = BODY_LIMIT_256K;
/** Evidence object / workspace Prowler scan import / statement export byte limit (`apps/api/crates/core/src/evidence_store.rs` `MAX_OBJECT_BYTES = 8 * 1024 * 1024`). */
export const EVIDENCE_OBJECT_MAX_BYTES = 8 * 1024 * 1024;
/** Google Directory portable export byte limit (`apps/api/crates/google-workspace/src/google_workspace/portable.rs` `MAX_BYTES = 64 * 1024`). */
export const GOOGLE_EXPORT_MAX_BYTES = BODY_LIMIT_64K;
/** Shorter connector/statement rationale text limit, in characters (`apps/api/crates/github/src/github_repositories.rs:395` & `apps/api/crates/bitbucket/src/bitbucket/constants.rs:124` `MAX_REASON_CHARS = 1000`, `apps/api/crates/controls/src/control_register/applicability_statements.rs:108`). */
export const SHORT_REASON_MAX = 1000;
/** Longest name of a team, system or device exempt from a policy, in characters (`apps/api/crates/controls/src/control_register/policies/exceptions.rs` `SUBJECT_MAX`). */
export const POLICY_EXCEPTION_SUBJECT_MAX = 160;
/** Custom rule ID and Prowler check ID character limit (`apps/api/crates/controls/src/custom_rules.rs` `RULE_ID_MAX = 128`, `prowler_imports/parser.rs`). */
export const CUSTOM_RULE_ID_MAX = 128;
/** Largest request that imports a policy file (`apps/api/crates/core/src/limits.rs` `POLICY_IMPORT_BODY_BYTES`). */
export const POLICY_IMPORT_BODY_BYTES = 9 * 1024 * 1024;
/** DNS domain name limit, in characters (`apps/api/crates/email-domain/src/email_domain/records.rs` `DOMAIN_MAX = 253`, RFC 1035). */
export const DOMAIN_MAX = 253;
/** The most websites one workspace lists (`apps/api/crates/websites/src/websites.rs` `MAX_WEBSITES = 20`). */
export const WEBSITES_MAX = 20;
/** Standard cursor-paged register page size (`evidence_documents.rs`, `workspace_activity.rs`, `control_register/prowler.rs`: 30). */
export const REGISTER_PAGE_SIZE = 30;
/** Records per request when a register reads its whole list: the most the controls and risks lists give in one page. */
export const WHOLE_LIST_PAGE_SIZE = 300;
/** Audit engagements the server returns on one page (`apps/api/crates/audit/src/audit_engagement.rs` `PAGE_SIZE = 50`). */
export const AUDIT_ENGAGEMENT_PAGE_SIZE = 50;
/** Rows an engagement shows at a time of a list it holds in full, such as its controls; the page itself chooses this, the server sends them all. */
export const AUDIT_ENGAGEMENT_LIST_PAGE_SIZE = 50;
/** Most records one bulk action takes: an owner batch or a bulk evidence request accepts 1 to the register page size of ids (`apps/api/crates/controls/src/control_register/revisions.rs` `batch_ids`, which `bulk_create` in `control_register/evidence_requests.rs` calls). */
export const BULK_SELECTION_MAX = REGISTER_PAGE_SIZE;
/** Most distinct owners one policy list read names; the server refuses more with a 400 (`apps/api/crates/controls/src/control_register/policies.rs` `parse_csv_filter`, `values.len() > 30`). */
export const POLICY_OWNER_FILTER_MAX = 30;
/** Longest retention or DSR erasure target record identifier (`apps/api/crates/audit/src/evidence_retention/types.rs` `MAX_RECORD_ID_LEN = 256`). */
export const RETENTION_RECORD_ID_MAX = 256;
/** Longest link to where a change was approved, in bytes (`apps/api/crates/core/src/limits.rs` `APPROVAL_LINK_BYTES = 2048`). */
export const APPROVAL_LINK_MAX = 2048;
/** Longest training material address (`apps/api/crates/controls/src/training.rs` `URL_MAX = 2048`). */
export const TRAINING_URL_MAX = 2048;
/** Longest training completion reference, such as a certificate number, in characters (`apps/api/crates/controls/src/training.rs` `REFERENCE_MAX = 160`). */
export const TRAINING_REFERENCE_MAX = 160;
/** Most questions one training asks (`apps/api/crates/controls/src/training/questions.rs` `MAX_QUESTIONS = 10`). */
export const TRAINING_QUESTIONS_MAX = 10;
/** Fewest and most answers one training question offers (`training/questions.rs` `OPTIONS = 2..=5`). */
export const TRAINING_OPTIONS_MIN = 2;
export const TRAINING_OPTIONS_MAX = 5;
/** Longest training question, in characters (`training/questions.rs` `QUESTION_MAX = 300`). */
export const TRAINING_QUESTION_MAX = 300;
/** Longest answer of a training question, in characters (`training/questions.rs` `OPTION_MAX = 160`). */
export const TRAINING_OPTION_MAX = 160;
/** Matches Astryx `@astryxdesign/core/src/Typeahead/BaseTypeahead.tsx:640` debounce interval. */
export const SEARCH_DEBOUNCE_MS = 150;

/** Longest asset description, in characters (`apps/api/crates/views/src/asset_routes.rs`). */
export const ASSET_DESCRIPTION_MAX = 1000;
/** Most inbox items one request marks as read; the server refuses more with a 400 (`apps/api/crates/views/src/notifications/inbox.rs` `MARK_LIMIT = 100`). */
export const INBOX_MARK_LIMIT = 100;
/** Most files the server has one workspace's model read in 24 hours (`apps/api/crates/controls/src/evidence_prechecks.rs` `CHECKS_PER_DAY = 100`). */
export const PRECHECKS_PER_DAY = 100;
/** Most answers, and most questions without one, that an import into the answer library reads (`apps/api/crates/controls/src/security_questionnaires/library_import.rs` `ANSWERS_MAX = 2_000`, `LEFT_OUT_MAX = 2_000`). */
export const IMPORTED_ANSWERS_MAX = 2000;
/** Most unconfirmed Trust Center requests kept behind a full list; beyond it the server drops the oldest (`apps/api/crates/audit/src/trust_center/access_requests.rs` `MAX_KEPT_REQUESTS = 1000`). */
export const KEPT_REQUESTS_MAX = 1000;
