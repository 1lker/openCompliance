import { ApiError } from "../api";
import { ControlApiError } from "../controls/transport";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import type { MongodbAtlasRuleAssessment, MongodbAtlasRun, MongodbAtlasRunFailure } from "./transport";

/** All 25 strictly read-only MongoDB Atlas rules shipped in the connector catalog. */
export const MONGODB_ATLAS_RULES: readonly { ruleId: string; title: string }[] = [
  {
    ruleId: "mongodb-atlas-org-mfa-required",
    title: "MongoDB Atlas organization requires multi-factor authentication (MFA) for Atlas-managed users",
  },
  {
    ruleId: "mongodb-atlas-org-owners-bounded",
    title: "Organization Owner privileges are limited to approved principals within bounds",
  },
  {
    ruleId: "mongodb-atlas-leavers-removed",
    title: "Every person recorded as having left has been removed from MongoDB Atlas",
  },
  {
    ruleId: "mongodb-atlas-org-api-access-list-required",
    title: "Organization requires IP access lists for the Atlas Administration API and no credential allows unrestricted CIDRs",
  },
  {
    ruleId: "mongodb-atlas-database-users-least-privilege",
    title: "Database users follow least privilege with bounded atlasAdmin/anyDatabase roles and cluster-scoped access",
  },
  {
    ruleId: "mongodb-atlas-org-users-allowed-domains",
    title: "All MongoDB Atlas organization users belong to approved corporate email domains",
  },
  {
    ruleId: "mongodb-atlas-inactive-users-and-stale-invites",
    title: "No active Atlas user is dormant past the inactivity limit and no pending organization invitation is stale",
  },
  {
    ruleId: "mongodb-atlas-service-account-secret-hygiene",
    title: "OAuth2 Service Account secrets have bounded validity and rotation, and legacy HTTP Digest API keys are controlled",
  },
  {
    ruleId: "mongodb-atlas-database-users-auth-method",
    title: "Database users avoid unapproved static SCRAM passwords and Atlas-managed X.509 certificates are not near expiry",
  },
  {
    ruleId: "mongodb-atlas-org-session-timeouts-and-support-access",
    title: "Organization enforces Atlas UI session timeouts (Public Preview), restricts unsolicited MongoDB Support access, and configures a security contact",
  },
  {
    ruleId: "mongodb-atlas-control-plane-events-no-unremediated-weakening",
    title: "No recent control-plane security downgrades remain unremediated in Organization Activity Feed events",
  },
  {
    ruleId: "mongodb-atlas-ip-access-list-no-wildcard",
    title: "No MongoDB Atlas project IP access list allows unrestricted internet access",
  },
  {
    ruleId: "mongodb-atlas-tls-min-version-and-ciphers",
    title: "Dedicated MongoDB Atlas clusters enforce minimum TLS 1.2 (or 1.3) and approved cipher suites",
  },
  {
    ruleId: "mongodb-atlas-cloud-backups-enabled",
    title: "Dedicated and Flex MongoDB Atlas clusters have Cloud Backups enabled with recent completed snapshots",
  },
  {
    ruleId: "mongodb-atlas-supported-mongodb-version",
    title: "Every MongoDB Atlas cluster runs a supported (non-EOL) MongoDB version",
  },
  {
    ruleId: "mongodb-atlas-private-connectivity",
    title: "Projects with dedicated MongoDB Atlas clusters use Private Endpoints or VPC Peering",
  },
  {
    ruleId: "mongodb-atlas-cmk-encryption-at-rest",
    title: "Dedicated MongoDB Atlas clusters enable Encryption at Rest using Customer Key Management (CMK)",
  },
  {
    ruleId: "mongodb-atlas-backup-pitr-and-retention",
    title: "Dedicated MongoDB Atlas clusters enable Continuous Cloud Backups (PITR) and meet retention targets",
  },
  {
    ruleId: "mongodb-atlas-resource-policy-compliance",
    title: "Organization Atlas Resource Policies are active and report zero non-compliant resources",
  },
  {
    ruleId: "mongodb-atlas-security-alerts-configured-and-addressed",
    title: "Security-relevant MongoDB Atlas alerts are enabled and open critical alerts are addressed",
  },
  {
    ruleId: "mongodb-atlas-cluster-termination-protection",
    title: "Production MongoDB Atlas clusters enable Termination Protection",
  },
  {
    ruleId: "mongodb-atlas-backup-restore-tested",
    title: "Backup restore jobs show a completed restore test within the review period",
  },
  {
    ruleId: "mongodb-atlas-cluster-hardening-process-args",
    title: "Dedicated MongoDB Atlas clusters disable server-side JavaScript, redact client log data, and restrict MongoDB employee access",
  },
  {
    ruleId: "mongodb-atlas-cmk-private-networking",
    title: "AWS KMS and Azure Key Vault customer-key connections enforce private networking",
  },
  {
    ruleId: "mongodb-atlas-project-ai-and-data-explorer-settings",
    title: "Project settings block sending sample database documents to third-party generative AI services",
  },
];

export type MongodbAtlasTestRow = {
  ruleId: string;
  title: string;
  outcome: CheckResult;
  summary: string | null;
  checkId: string | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
};

const COVERAGE_KINDS: Record<MongodbAtlasRuleAssessment["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

/** Joins the 25 shipped rules with the latest run's checks and receipt assessments. */
export function buildTestRows(latestRun: MongodbAtlasRun | null): MongodbAtlasTestRow[] {
  const checksByRule = new Map((latestRun?.checks ?? []).map((item) => [item.ruleId, item]));
  const assessmentsByRule = new Map((latestRun?.receipt.assessments ?? []).map((item) => [item.ruleId, item]));
  const titlesByRule = new Map(MONGODB_ATLAS_RULES.map((rule) => [rule.ruleId, rule.title]));
  const orderedIds = [
    ...MONGODB_ATLAS_RULES.map((rule) => rule.ruleId),
    ...(latestRun?.checks ?? []).map((item) => item.ruleId),
    ...(latestRun?.receipt.assessments ?? []).map((item) => item.ruleId),
  ];
  const seen = new Set<string>();
  const rows: MongodbAtlasTestRow[] = [];

  for (const ruleId of orderedIds) {
    if (seen.has(ruleId)) continue;
    seen.add(ruleId);
    const check = checksByRule.get(ruleId);
    const assessment = assessmentsByRule.get(ruleId);
    rows.push({
      ruleId,
      title: titlesByRule.get(ruleId) ?? ruleId,
      outcome: (check?.outcome ?? assessment?.outcome ?? "not_run") as CheckResult,
      summary: assessment?.summary ?? check?.description ?? null,
      checkId: check?.checkId ?? null,
      coverage: assessment ? COVERAGE_KINDS[assessment.coverage] : null,
      coverageReasons: (assessment?.coverageReasons ?? []) as CoverageReason[],
    });
  }
  return rows;
}

/** Matches server `valid_atlas_id`: 1..=64 ASCII alphanumeric, hyphen, or underscore characters. */
export function isValidAtlasId(value: string): boolean {
  const trimmed = value.trim();
  return /^[A-Za-z0-9_-]{1,64}$/.test(trimmed);
}

/** Matches server `valid_client_id`: 1..=256 printable non-whitespace ASCII characters without ':' (RFC 7617 §2). */
export function isValidClientId(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length >= 1 && trimmed.length <= 256 && /^[\x21-\x39\x3B-\x7E]+$/.test(trimmed);
}

/** Why a run read nothing, in plain words without exposing raw API codes. */
export const RUN_FAILURES: Record<MongodbAtlasRunFailure, { title: string; description: string }> = {
  token_unreadable: {
    title: "The Service Account secret could not be opened",
    description: "Nothing was read. Check the encryption key and reconnect MongoDB Atlas so the secret is sealed again.",
  },
  token_refused: {
    title: "MongoDB Atlas refused the Service Account credentials",
    description: "Nothing was read. The client secret may have expired or been revoked: update the secret file and reconnect, then run again.",
  },
  no_scope: {
    title: "MongoDB Atlas refused the Service Account permissions",
    description: "Nothing was read. Confirm the Service Account holds Organization Read Only and that the server IP is on its API IP access list.",
  },
  unavailable: {
    title: "MongoDB Atlas could not be reached",
    description: "Nothing was read. Run again; connection health updates when MongoDB Atlas answers.",
  },
};

export function isAccessFailure(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

export function verifyErrorDetails(error: unknown): { title: string; description: string } {
  const code = error instanceof ControlApiError ? error.code : undefined;
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return {
      title: "MongoDB Atlas is not connected",
      description: "No stored MongoDB Atlas connection was found for this workspace. Connect MongoDB Atlas first.",
    };
  }
  switch (code) {
    case "connector_disconnected":
      return {
        title: "MongoDB Atlas is disconnected",
        description: "Reconnect MongoDB Atlas before verifying credentials.",
      };
    case "collection_paused":
      return {
        title: "Collection is paused",
        description: "An administrator must confirm this restored installation before verifying connections.",
      };
    case "mongodb_atlas_credentials_refused":
      return {
        title: "MongoDB Atlas refused the Service Account credentials",
        description: "Check the Client ID and server secret file, reconnect MongoDB Atlas, and verify again.",
      };
    case "mongodb_atlas_permission_denied":
      return {
        title: "MongoDB Atlas denied organization access",
        description: "Assign the Organization Read Only role to the Service Account and allowlist the server egress IP on its API IP access list.",
      };
    case "mongodb_atlas_plan_not_included":
      return {
        title: "This Atlas tier did not allow verification",
        description: "Check the target organization ID and verify again.",
      };
    case "mongodb_atlas_rate_limited":
      return {
        title: "MongoDB Atlas rate-limited the verification",
        description: "Wait a moment and verify again.",
      };
    case "mongodb_atlas_unavailable":
      return {
        title: "MongoDB Atlas could not be reached",
        description: "Try verifying again once MongoDB Atlas responds.",
      };
    default:
      return {
        title: "The MongoDB Atlas connection could not be verified",
        description: "Try again. Setup check lists deployment issues.",
      };
  }
}

export function connectErrorMessage(error: unknown): string {
  const code = error instanceof ControlApiError ? error.code : undefined;
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return "MongoDB Atlas is not configured on this server for this workspace.";
  }
  switch (code) {
    case "invalid_mongodb_atlas_request":
      return "Check the Organization ID, Client ID, and that the server secret file is readable.";
    case "mongodb_atlas_credentials_refused":
      return "MongoDB Atlas refused the Service Account credentials. Check the Client ID and secret file.";
    case "mongodb_atlas_permission_denied":
      return "MongoDB Atlas denied access to that organization. Check the Organization Read Only role and API IP access list.";
    case "mongodb_atlas_plan_not_included":
      return "MongoDB Atlas reported that the target organization plan does not allow this request.";
    case "mongodb_atlas_rate_limited":
      return "MongoDB Atlas rate-limited the request. Wait a moment and try again.";
    case "mongodb_atlas_unavailable":
      return "MongoDB Atlas could not be reached. Try again.";
    case "collection_paused":
      return "Collection is paused until an administrator confirms this restored installation.";
    default:
      return "MongoDB Atlas could not be connected. Try again.";
  }
}

export function runErrorFeedback(error: unknown): { message: string; retryable: boolean; shouldRefresh: boolean } {
  const code = error instanceof ControlApiError ? error.code : undefined;
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return { message: "MongoDB Atlas is not connected.", retryable: false, shouldRefresh: true };
  }
  switch (code) {
    case "mongodb_atlas_run_in_progress":
      return { message: "A run is already in progress.", retryable: false, shouldRefresh: true };
    case "connector_disconnected":
      return { message: "MongoDB Atlas is disconnected.", retryable: false, shouldRefresh: true };
    case "collection_paused":
      return {
        message: "Collection is paused until an administrator confirms this restored installation.",
        retryable: false,
        shouldRefresh: true,
      };
    case "mongodb_atlas_not_connected":
      return { message: "The connection changed during the run. Try running again.", retryable: false, shouldRefresh: true };
    case "mongodb_atlas_run_superseded":
      return { message: "Another run superseded this one.", retryable: false, shouldRefresh: true };
    default:
      return { message: "The MongoDB Atlas tests could not run.", retryable: true, shouldRefresh: false };
  }
}

export function scheduleErrorFeedback(error: unknown): { message: string; shouldRefresh: boolean } {
  const code = error instanceof ControlApiError ? error.code : undefined;
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return { message: "MongoDB Atlas is not connected.", shouldRefresh: true };
  }
  if (code === "connector_disconnected") {
    return { message: "MongoDB Atlas is disconnected.", shouldRefresh: true };
  }
  if (code === "invalid_schedule_interval") {
    return { message: "Enter a whole number of hours from 1 to 168.", shouldRefresh: false };
  }
  return { message: "The schedule could not be saved. Try again.", shouldRefresh: true };
}

export function disconnectErrorFeedback(error: unknown): { message: string; shouldRefresh: boolean } {
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return { message: "MongoDB Atlas is already disconnected.", shouldRefresh: true };
  }
  return { message: "MongoDB Atlas could not be disconnected. Try again.", shouldRefresh: false };
}
