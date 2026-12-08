import { ControlApiError } from "../controls/transport";
import type { components } from "../generated/schema";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import type { DigitaloceanPlan, DigitaloceanRun, DigitaloceanRunFailure } from "./transport";

/** All 32 automated DigitalOcean posture checks in catalog order. */
export const DIGITALOCEAN_TESTS: readonly { ruleId: string; title: string }[] = [
  { ruleId: "digitalocean-spaces-keys-least-privilege", title: "Spaces access keys are scoped per bucket rather than granted blanket fullaccess" },
  { ruleId: "digitalocean-spaces-keys-rotated", title: "Spaces access keys are rotated within the operator's maximum key age" },
  { ruleId: "digitalocean-ssh-keys-strong-algorithms", title: "Team SSH public keys use approved modern key algorithms and key lengths" },
  { ruleId: "digitalocean-ssh-keys-approved-inventory", title: "Only operator-approved SSH public keys are registered on the team" },
  { ruleId: "digitalocean-log-export-configured", title: "Infrastructure, App Platform, and workload logs are forwarded to a retained external logging destination or sink" },
  { ruleId: "digitalocean-microvm-tokens-expire", title: "MicroVM access tokens have an expiration date set and do not exceed the operator's maximum lifetime" },
  { ruleId: "digitalocean-firewall-no-open-admin-ports", title: "No Cloud Firewall allows inbound SSH or RDP from the entire internet" },
  { ruleId: "digitalocean-firewall-no-open-sensitive-ports", title: "No Cloud Firewall exposes sensitive database or internal service ports to the internet" },
  { ruleId: "digitalocean-droplets-have-firewall", title: "Every active public-facing Droplet is protected by a Cloud Firewall" },
  { ruleId: "digitalocean-vpc-custom-isolation", title: "Production workloads reside in dedicated non-default VPC networks" },
  { ruleId: "digitalocean-lb-https-and-redirect", title: "External HTTP Load Balancers enforce HTTPS and redirect HTTP to HTTPS" },
  { ruleId: "digitalocean-lb-strong-tls-cipher-policy", title: "TLS-terminating Load Balancers use the STRONG TLS cipher policy" },
  { ruleId: "digitalocean-database-trusted-sources-restricted", title: "Every Managed Database cluster restricts inbound access via Trusted Sources" },
  { ruleId: "digitalocean-database-tls-enforced", title: "Every Managed Database cluster requires TLS/SSL for client connections" },
  { ruleId: "digitalocean-database-supported-version", title: "Every Managed Database cluster runs a supported engine version" },
  { ruleId: "digitalocean-database-backups-present", title: "Every backup-capable Managed Database cluster has recent automated backups" },
  { ruleId: "digitalocean-database-high-availability", title: "Production Managed Database clusters have standby nodes for high availability" },
  { ruleId: "digitalocean-database-logsink-and-audit-logging", title: "Managed Database clusters forward logs to a secure Logsink and enable engine audit logging" },
  { ruleId: "digitalocean-doks-supported-version-and-auto-upgrade", title: "Every DOKS cluster runs a supported Kubernetes version with auto-upgrade enabled" },
  { ruleId: "digitalocean-doks-ha-and-surge-upgrade", title: "Production DOKS clusters enable High Availability control plane and surge upgrades" },
  { ruleId: "digitalocean-doks-network-isolation-and-control-plane-firewall", title: "DOKS clusters are placed in a VPC and restrict control-plane / worker network exposure" },
  { ruleId: "digitalocean-doks-sso-enforced", title: "DOKS clusters enforce OIDC Single Sign-On for cluster authentication" },
  { ruleId: "digitalocean-certificates-valid-and-not-expiring", title: "All DigitalOcean TLS certificates are verified and not expiring soon" },
  { ruleId: "digitalocean-cdn-custom-domain-tls", title: "Every Spaces CDN custom domain uses a verified, non-expiring TLS certificate" },
  { ruleId: "digitalocean-app-platform-tls-and-threat-control", title: "App Platform domains enforce TLS 1.2+ with active certificates and threat control" },
  { ruleId: "digitalocean-droplet-backups-enabled", title: "Every in-scope Droplet has automated backups enabled with recent backups" },
  { ruleId: "digitalocean-volume-snapshots-recent", title: "Every in-scope Block Storage Volume has a recent snapshot" },
  { ruleId: "digitalocean-monitoring-alert-policies-active", title: "Active monitoring alert policies cover production Droplets and Managed Databases" },
  { ruleId: "digitalocean-app-platform-secrets-encrypted", title: "Sensitive App Platform environment variables are stored as encrypted SECRET variables" },
  { ruleId: "digitalocean-secrets-manager-rotation-hygiene", title: "DigitalOcean Secrets Manager secrets are rotated within the operator's age limit" },
  { ruleId: "digitalocean-cspm-recent-scan-completed", title: "DigitalOcean CSPM is enabled and has completed a recent security posture scan" },
  { ruleId: "digitalocean-cspm-no-critical-high-findings", title: "No unresolved Critical or High DigitalOcean CSPM findings remain open" },
];

export const PLAN_LABELS: Record<DigitaloceanPlan, string> = {
  standard: "Standard (CSPM Free)",
  cspm_basic: "CSPM Basic",
  unknown: "Not specified",
};

export const PLAN_OPTIONS: readonly { value: DigitaloceanPlan; label: string }[] = [
  { value: "standard", label: PLAN_LABELS.standard },
  { value: "cspm_basic", label: PLAN_LABELS.cspm_basic },
  { value: "unknown", label: PLAN_LABELS.unknown },
];

export function isDigitaloceanPlan(value: string | null): value is DigitaloceanPlan {
  return value !== null && Object.hasOwn(PLAN_LABELS, value);
}

export const COVERAGE_KINDS: Record<components["schemas"]["ConnectorCoverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

/** Why a collection run read nothing, in plain words without exposing API error codes. */
export const RUN_FAILURES: Record<DigitaloceanRunFailure, { title: string; description: string }> = {
  token_unreadable: {
    title: "The Personal Access Token could not be read",
    description: "Nothing was read. Check that OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE names a readable file holding the token, then reconnect or run again.",
  },
  token_refused: {
    title: "DigitalOcean refused the Personal Access Token",
    description: "Nothing was read. The token may have expired or been revoked, or it may belong to another team. Update the token file and reconnect.",
  },
  no_scope: {
    title: "DigitalOcean granted none of the required read scopes",
    description: "Nothing was read. Issue a custom-scoped read-only Personal Access Token with the scopes listed under Access, then reconnect.",
  },
  unavailable: {
    title: "DigitalOcean could not be reached",
    description: "Nothing was read. Try running again; connection health updates when DigitalOcean answers.",
  },
};

export type DigitalOceanTestRow = {
  ruleId: string;
  title: string;
  checkId: string | null;
  outcome: CheckResult;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  evaluatedCount: number | null;
  failingCount: number | null;
};

/** Joins the 32 shipped DigitalOcean checks with the latest run's recorded checks and rule assessments. */
export function buildTestRows(latestRun: DigitaloceanRun | null): DigitalOceanTestRow[] {
  const checksByRule = new Map((latestRun?.checks ?? []).map((check) => [check.ruleId, check]));
  const assessmentsByRule = new Map(
    (latestRun?.receipt.assessments ?? []).map((assessment) => [assessment.ruleId, assessment]),
  );
  const titleByRule = new Map(DIGITALOCEAN_TESTS.map((item) => [item.ruleId, item.title]));
  const orderedIds = [
    ...DIGITALOCEAN_TESTS.map((item) => item.ruleId),
    ...(latestRun?.checks ?? []).map((check) => check.ruleId).filter((ruleId) => !titleByRule.has(ruleId)),
  ];

  return orderedIds.map((ruleId) => {
    const check = checksByRule.get(ruleId);
    const assessment = assessmentsByRule.get(ruleId);
    const title = titleByRule.get(ruleId) ?? ruleId;
    if (!check && !assessment) {
      return {
        ruleId,
        title,
        checkId: null,
        outcome: "not_run",
        coverage: null,
        coverageReasons: [],
        evaluatedCount: null,
        failingCount: null,
      };
    }
    return {
      ruleId,
      title,
      checkId: check?.checkId ?? null,
      outcome: (check?.outcome ?? assessment?.outcome ?? "not_run") as CheckResult,
      coverage: assessment ? COVERAGE_KINDS[assessment.coverage] : null,
      coverageReasons: assessment?.coverageReasons ?? [],
      evaluatedCount: assessment?.evaluatedCount ?? null,
      failingCount: assessment?.failingCount ?? null,
    };
  });
}

export function countMissingPermissionTests(latestRun: DigitaloceanRun | null): number {
  if (!latestRun) return 0;
  return latestRun.receipt.assessments.filter((assessment) =>
    assessment.coverageReasons.includes("missing_permission"),
  ).length;
}

export type FailureNotice = { title: string; description: string };

/** Translates a connect error into plain operator guidance without raw API codes. */
export function connectErrorMessage(error: unknown): string {
  const code = error instanceof ControlApiError ? error.code : undefined;
  const status = error instanceof ControlApiError ? error.status : undefined;
  switch (code) {
    case "digitalocean_token_unreadable":
      return "The server could not read the DigitalOcean token file. Check OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE and try again.";
    case "digitalocean_token_refused":
      return "DigitalOcean refused the Personal Access Token. Check that the token is active and try again.";
    case "digitalocean_missing_account_scope":
      return "DigitalOcean accepted the token, but it lacks the account:read scope. Grant account:read and try again.";
    case "digitalocean_plan_restricted":
      return "DigitalOcean reported a plan restriction for this token. Check the account plan and try again.";
    case "collection_paused":
      return "Collection is paused until an administrator confirms this restored installation.";
    case "digitalocean_unavailable":
      return "DigitalOcean could not be reached. Try again.";
    default:
      if (status === 404) return "DigitalOcean is not configured for this workspace on the server.";
      if (status === 400) return "The connection settings were rejected. Check your selection and try again.";
      if (status === 502) return "DigitalOcean could not be reached. Try again.";
      return "DigitalOcean could not be connected. Try again.";
  }
}

/** Translates a verify error into a notice title and description without raw API codes. */
export function verifyFailureNotice(error: unknown): FailureNotice {
  const code = error instanceof ControlApiError ? error.code : undefined;
  const status = error instanceof ControlApiError ? error.status : undefined;
  switch (code) {
    case "digitalocean_token_refused":
      return {
        title: "DigitalOcean refused the stored Personal Access Token",
        description: "The token may have expired or been revoked. Update OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE and reconnect.",
      };
    case "digitalocean_missing_account_scope":
      return {
        title: "The token lacks the account:read scope",
        description: "DigitalOcean refused identity verification because account:read is missing. Issue a token with account:read and reconnect.",
      };
    case "digitalocean_plan_restricted":
      return {
        title: "DigitalOcean reported a plan restriction",
        description: "Check the team's DigitalOcean plan entitlements and try verifying again.",
      };
    case "digitalocean_target_changed":
      return {
        title: "The token now resolves to a different DigitalOcean account",
        description: "Verification stopped before recording changes. Reconnect DigitalOcean to switch accounts.",
      };
    case "connector_disconnected":
      return {
        title: "DigitalOcean is disconnected",
        description: "Reconnect DigitalOcean before verifying the connection.",
      };
    case "collection_paused":
      return {
        title: "Collection is paused",
        description: "An administrator must confirm this restored installation before verifying connections.",
      };
    case "digitalocean_unavailable":
      return {
        title: "DigitalOcean could not be reached",
        description: "DigitalOcean did not answer the verification request. Try again.",
      };
    default:
      if (status === 404) {
        return {
          title: "DigitalOcean is not connected",
          description: "Connect DigitalOcean before verifying the connection.",
        };
      }
      if (status === 502) {
        return {
          title: "DigitalOcean could not be reached",
          description: "DigitalOcean did not answer the verification request. Try again.",
        };
      }
      return {
        title: "The DigitalOcean connection could not be verified",
        description: "Try again. Setup check lists what the server sees.",
      };
  }
}

/** Translates a manual run failure into a concise toast message without raw API codes. */
export function runErrorMessage(error: unknown): string {
  const code = error instanceof ControlApiError ? error.code : undefined;
  const status = error instanceof ControlApiError ? error.status : undefined;
  switch (code) {
    case "digitalocean_run_in_progress":
      return "A run is already in progress";
    case "connector_disconnected":
      return "DigitalOcean is disconnected";
    case "digitalocean_target_changed":
      return "The token now resolves to a different DigitalOcean account. Reconnect DigitalOcean.";
    case "digitalocean_run_superseded":
      return "This run was superseded by a newer run.";
    case "digitalocean_connection_changed":
      return "The DigitalOcean connection changed during the run. Try again.";
    case "collection_paused":
      return "Collection is paused until an administrator confirms this restored installation.";
    default:
      if (status === 404) return "DigitalOcean is not connected.";
      return "The DigitalOcean tests could not run.";
  }
}

/** Translates a schedule mutation failure into plain operator text. */
export function scheduleErrorMessage(error: unknown): string {
  const code = error instanceof ControlApiError ? error.code : undefined;
  const status = error instanceof ControlApiError ? error.status : undefined;
  if (code === "connector_disconnected") return "DigitalOcean is disconnected.";
  if (code === "invalid_schedule_interval" || status === 400) return "Enter a whole number of hours from 1 to 168.";
  if (status === 404) return "DigitalOcean is not connected.";
  return "The schedule could not be saved. Try again.";
}

/** Translates a disconnect failure into plain operator text. */
export function disconnectErrorMessage(error: unknown): string {
  const status = error instanceof ControlApiError ? error.status : undefined;
  if (status === 404) return "DigitalOcean is already disconnected.";
  return "DigitalOcean could not be disconnected. Try again.";
}
