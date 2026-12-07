import { ApiError } from "../api";
import { ControlApiError } from "../controls/transport";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import type { RenderPlan, RenderRuleAssessment, RenderRun, RenderRunFailure } from "./transport";

export type RenderRuleInfo = {
  ruleId: string;
  title: string;
};

/** All 29 shipped Render compliance rules, in catalog order. */
export const RENDER_RULES: readonly RenderRuleInfo[] = [
  { ruleId: "render-admins-mfa", title: "Every active Render workspace administrator has MFA enabled" },
  { ruleId: "render-all-members-mfa", title: "Every active Render workspace member has MFA enabled" },
  { ruleId: "render-leavers-removed", title: "Every person recorded as having left is removed or inactive in Render" },
  { ruleId: "render-workspace-audit-logs-active", title: "Render workspace audit logs are available and recording workspace activity" },
  { ruleId: "render-org-audit-logs-active", title: "Render organization audit logs are available and recording organization-level events" },
  { ruleId: "render-admin-count", title: "The number of Render workspace administrators stays within the operator's bounds" },
  { ruleId: "render-members-linked-to-people", title: "Every active Render workspace member belongs to a known person or an approved external account" },
  { ruleId: "render-members-allowed-domains", title: "Only accounts from approved email domains hold access to the Render workspace" },
  { ruleId: "render-no-inactive-members", title: "No Render workspace member remains in an inactive state" },
  { ruleId: "render-postgres-ip-allowlist-restricted", title: "No Render Postgres database allows unrestricted public internet access (0.0.0.0/0)" },
  { ruleId: "render-key-value-ip-allowlist-restricted", title: "No Render Key Value instance allows unrestricted public internet access (0.0.0.0/0)" },
  { ruleId: "render-postgres-pitr-available", title: "Every paid primary Render Postgres database has point-in-time recovery (PITR) available" },
  { ruleId: "render-postgres-supported-version", title: "Every active Render Postgres database runs an upstream-supported PostgreSQL major version" },
  { ruleId: "render-production-environments-protected", title: "Production project environments are marked protected so only admins can read secrets or make destructive changes" },
  { ruleId: "render-log-stream-configured", title: "Workspace service and datastore logs are streamed to an external collector and not dropped for production resources" },
  { ruleId: "render-environment-network-isolation", title: "Project environments block cross-environment private network traffic" },
  { ruleId: "render-public-services-approved", title: "Only operator-approved Render services are deployed as internet-facing web services or static sites" },
  { ruleId: "render-custom-domains-verified", title: "All custom domains attached to active Render services are DNS-verified for managed TLS" },
  { ruleId: "render-postgres-high-availability", title: "Eligible production Render Postgres databases have High Availability (standby failover) enabled" },
  { ruleId: "render-disks-snapshots-recent", title: "Every Render persistent disk has a recent automated snapshot" },
  { ruleId: "render-env-groups-scoped-to-environments", title: "Environment groups are scoped to a single project environment rather than shared workspace-wide" },
  { ruleId: "render-key-value-supported-engine", title: "No Render Key Value instance runs unmaintained legacy Redis 6" },
  { ruleId: "render-services-deploy-after-ci-or-manual", title: "Git-backed production Render services do not auto-deploy on raw commit without CI checks or manual approval" },
  { ruleId: "render-web-services-ip-allowlist-restricted", title: "Designated internal or restricted Render web services and static sites enforce inbound IP allow lists" },
  { ruleId: "render-custom-domain-onrender-subdomain-disabled", title: "Web services and static sites fronted by verified custom domains disable their default onrender.com subdomain" },
  { ruleId: "render-static-sites-hsts-header", title: "Render static sites set a Strict-Transport-Security (HSTS) response header" },
  { ruleId: "render-key-value-persistence-enabled", title: "Stateful Render Key Value instances enable disk-backed persistence" },
  { ruleId: "render-postgres-storage-autoscaling", title: "Flexible paid Render Postgres databases enable storage autoscaling to prevent storage-exhaustion suspension" },
  { ruleId: "render-postgres-credential-rotation", title: "Render-managed Postgres credentials are rotated regularly and stale non-default users are removed" },
];

const RENDER_RULE_TITLES = new Map(RENDER_RULES.map((rule) => [rule.ruleId, rule.title]));

export const PLAN_LABELS: Record<RenderPlan, string> = {
  unknown: "Not declared",
  hobby: "Hobby",
  pro: "Pro",
  scale: "Scale",
  enterprise: "Enterprise",
};

export const PLAN_OPTIONS: { value: RenderPlan; label: string }[] = (
  ["unknown", "hobby", "pro", "scale", "enterprise"] as const
).map((value) => ({ value, label: PLAN_LABELS[value] }));

export function isRenderPlan(value: string | null): value is RenderPlan {
  return value !== null && Object.hasOwn(PLAN_LABELS, value);
}

/** Matches the server's Render owner/organization ID check: 1..128 printable ASCII chars, no `/`, not `.` or `..`. */
export function isValidRenderIdentifier(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 128 || trimmed === "." || trimmed === "..") return false;
  for (let index = 0; index < trimmed.length; index += 1) {
    const code = trimmed.charCodeAt(index);
    if (code < 0x21 || code > 0x7e || code === 0x2f) return false;
  }
  return true;
}

export const COVERAGE_KINDS: Record<RenderRuleAssessment["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

export type RenderNoticeFailure = {
  title: string;
  description: string;
};

/** Why a run read nothing, in plain language without exposing raw API error codes. */
export const RUN_FAILURES: Record<RenderRunFailure, RenderNoticeFailure> = {
  token_unreadable: {
    title: "The Render API key could not be read",
    description: "Nothing was read. Check Setup check to confirm the server key file is readable, then connect and run again.",
  },
  token_refused: {
    title: "Render refused the API key",
    description: "Nothing was read. The key may have expired or been revoked: update the server key file, connect again, then run again.",
  },
  no_scope: {
    title: "Render granted none of the required read-only scopes",
    description: "Nothing was read. Grant the required non-secret Read scopes on the scoped API key in Render, then run again.",
  },
  unavailable: {
    title: "Render could not be reached",
    description: "Nothing was read. Run again; connection health updates when Render answers.",
  },
};

export type RenderTestRow = {
  ruleId: string;
  title: string;
  outcome: CheckResult;
  summary: string | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkId: string | null;
};

export function buildTestRows(latestRun: RenderRun | null): RenderTestRow[] {
  const checksById = new Map((latestRun?.checks ?? []).map((check) => [check.ruleId, check]));
  const assessmentsById = new Map((latestRun?.receipt.assessments ?? []).map((item) => [item.ruleId, item]));
  const ruleIds = [
    ...new Set([
      ...RENDER_RULES.map((rule) => rule.ruleId),
      ...(latestRun?.checks.map((check) => check.ruleId) ?? []),
    ]),
  ];
  return ruleIds.map((ruleId) => {
    const check = checksById.get(ruleId);
    const assessment = assessmentsById.get(ruleId);
    const outcome = (check?.outcome ?? assessment?.outcome ?? "not_run") as CheckResult;
    return {
      ruleId,
      title: RENDER_RULE_TITLES.get(ruleId) ?? ruleId,
      outcome,
      summary: check?.description ?? assessment?.summary ?? null,
      coverage: assessment ? COVERAGE_KINDS[assessment.coverage] : null,
      coverageReasons: assessment?.coverageReasons ?? [],
      checkId: check?.checkId ?? null,
    };
  });
}

/** A signed-out or refused response: handled centrally by the query client's session scope. */
export function isAccessFailure(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

export function connectErrorMessage(error: unknown): string {
  const code = error instanceof ControlApiError ? error.code : undefined;
  switch (code) {
    case "render_token_file_unreadable":
      return "The server's Render API key file could not be read. Check Setup check and try again.";
    case "render_org_audit_pair_required":
      return "Configure the organization audit log API key file on the server before setting an organization ID.";
    case "render_org_audit_token_file_unreadable":
      return "The server's organization audit log API key file could not be read. Check Setup check and try again.";
    case "render_token_refused":
      return "Render refused the workspace API key from the server key file.";
    case "render_org_audit_token_refused":
      return "Render refused the organization audit log API key.";
    case "render_scope_missing":
      return "Render refused a required read-only scope on the API key.";
    case "render_owner_not_found":
      return "No matching Render workspace was found for this API key.";
    case "render_plan_not_included":
      return "The Render workspace plan does not include the requested audit access.";
    case "render_rate_limited":
      return "Render limited API requests. Wait a moment and try again.";
    case "render_unavailable":
      return "Render could not be reached. Try again.";
    case "render_seal_unavailable":
      return "The server could not seal the Render API key. Check Setup check and try again.";
    case "collection_paused":
      return "Collection is paused until an administrator confirms this restored installation.";
    default:
      if (error instanceof ApiError && error.status === 404) {
        return "The Render connector is not enabled for this workspace.";
      }
      return "Render could not be connected. Check the IDs and server key file, then try again.";
  }
}

export function verifyFailureNotice(error: unknown): RenderNoticeFailure {
  const code = error instanceof ControlApiError ? error.code : undefined;
  switch (code) {
    case "render_token_refused":
      return {
        title: "Render refused the stored API key",
        description: "The API key may have been revoked or rotated. Update the server key file and connect again.",
      };
    case "render_org_audit_token_refused":
      return {
        title: "Render refused the organization audit log key",
        description: "Update the organization audit log API key file on the server and connect again.",
      };
    case "render_scope_missing":
      return {
        title: "Render refused a required read-only scope",
        description: "Grant the required non-secret Read scopes on the API key in Render, then verify again.",
      };
    case "render_owner_not_found":
      return {
        title: "The connected Render workspace could not be found",
        description: "The stored API key no longer sees the connected Render workspace. Connect again to select a workspace.",
      };
    case "render_plan_not_included":
      return {
        title: "The Render workspace plan does not include this check",
        description: "Confirm the workspace plan in Render or update the connection settings.",
      };
    case "connector_disconnected":
      return {
        title: "Render is disconnected",
        description: "Connect Render again before verifying the connection.",
      };
    case "collection_paused":
      return {
        title: "Collection is paused",
        description: "An administrator must confirm this restored installation before verifying connections.",
      };
    case "render_connection_changed":
      return {
        title: "The Render connection changed during verification",
        description: "The connection was updated while verifying. Verify again.",
      };
    case "render_rate_limited":
      return {
        title: "Render limited API requests",
        description: "Wait a moment and verify the connection again.",
      };
    case "render_unavailable":
      return {
        title: "Render could not be reached",
        description: "Check outbound access to Render and verify again.",
      };
    default:
      if (error instanceof ApiError && error.status === 404) {
        return {
          title: "No Render connection is saved",
          description: "Connect Render before verifying the connection.",
        };
      }
      return {
        title: "The Render connection could not be verified",
        description: "Try again. Setup check lists any server configuration issue.",
      };
  }
}

export function runErrorMessage(error: unknown): { message: string; retryable: boolean; shouldRefresh: boolean } {
  const code = error instanceof ControlApiError ? error.code : undefined;
  if (code === "render_run_in_progress") {
    return { message: "A run is already in progress.", retryable: false, shouldRefresh: true };
  }
  if (code === "connector_disconnected") {
    return { message: "Render is disconnected.", retryable: false, shouldRefresh: true };
  }
  if (code === "collection_paused") {
    return {
      message: "Collection is paused until an administrator confirms this restored installation.",
      retryable: false,
      shouldRefresh: true,
    };
  }
  if (code === "render_connection_changed" || code === "render_run_superseded") {
    return { message: "The Render connection changed during the run. Try again.", retryable: true, shouldRefresh: true };
  }
  if (error instanceof ApiError && error.status === 404) {
    return { message: "No Render connection exists for this workspace.", retryable: false, shouldRefresh: true };
  }
  return { message: "Render tests could not run.", retryable: true, shouldRefresh: false };
}

export function scheduleErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  const code = error instanceof ControlApiError ? error.code : undefined;
  if (code === "connector_disconnected") {
    return { message: "Render is disconnected. Connect Render again to schedule runs.", shouldRefresh: true };
  }
  if (code === "invalid_schedule_interval") {
    return { message: "Enter a whole number of hours from 1 to 168.", shouldRefresh: false };
  }
  if (error instanceof ApiError && error.status === 404) {
    return { message: "No Render connection exists for this workspace.", shouldRefresh: true };
  }
  return { message: "The schedule could not be saved. Try again.", shouldRefresh: true };
}

export function disconnectErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  if (error instanceof ApiError && error.status === 404) {
    return { message: "No Render connection exists for this workspace.", shouldRefresh: true };
  }
  return { message: "Render could not be disconnected. Try again.", shouldRefresh: false };
}
