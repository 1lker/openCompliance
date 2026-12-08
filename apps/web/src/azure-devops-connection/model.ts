import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { stateValueText, type TestSetting } from "../test-catalog/settings";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import { meets, reachesSection } from "../workspace-session/capabilities";
import {
  parseOrganizationConflict,
  parseRetrospectiveApproverRejection,
  type AzureDevopsAuthKind,
  type AzureDevopsNotCoveredReason,
  type AzureDevopsPrReceipt,
  type AzureDevopsPrVerdict,
  type AzureDevopsRepository,
  type AzureDevopsRun,
  type AzureDevopsRunCheck,
} from "./transport";

export const AZURE_DEVOPS_MARK = { kind: "connector", id: "azure_devops" } as const;
export const EMERGENCY_RULE_ID = "ado-merged-pr-approved";
export const EMERGENCY_SETTING_KEYS = ["emergency_label", "retrospective_approval_days"] as const;
export const REASON_LIMIT = 2000;

/** All 11 Azure DevOps Services compliance rules shipped by the connector. */
export const AZURE_DEVOPS_RULES = [
  { ruleId: "ado-merged-pr-approved", title: "Completed pull requests approved" },
  { ruleId: "ado-min-reviewers-policy", title: "Minimum reviewers policy enforced" },
  { ruleId: "ado-creator-vote-not-counted", title: "Pull request creators cannot approve own changes" },
  { ruleId: "ado-auditing-on", title: "Organisation auditing enabled" },
  { ruleId: "ado-collection-admins-approved", title: "Project Collection Administrators approved" },
  { ruleId: "ado-users-linked-to-current-people", title: "Users linked to current people" },
  { ruleId: "ado-public-projects-approved", title: "Public projects approved" },
  { ruleId: "ado-in-scope-repositories-covered", title: "In-scope repositories covered" },
  { ruleId: "ado-advsec-scanning-enabled", title: "Advanced Security scanning enabled" },
  { ruleId: "ado-advsec-critical-high-within-sla", title: "Critical and high Advanced Security alerts within SLA" },
  { ruleId: "ado-advsec-secret-alerts-resolved", title: "Advanced Security secret alerts resolved in time" },
] as const;

export const AUTH_KIND_LABELS: Record<AzureDevopsAuthKind, string> = {
  entra_client_secret: "Entra client secret",
  entra_client_certificate: "Entra certificate",
  entra_managed_identity: "Entra managed identity",
  pat: "Personal access token",
  delegated_token: "Entra delegated token",
};

export const RUN_FAILURES: Record<string, { title: string; description: string }> = {
  credential_unreadable: {
    title: "The Azure DevOps credential could not be read",
    description: "Nothing was read. Check the server's configured credential file, then run again.",
  },
  credential_refused: {
    title: "Azure DevOps refused the credential",
    description: "Nothing was read. The credential may have expired or been revoked: update the server credential, then run again.",
  },
  missing_permission: {
    title: "Azure DevOps refused required permissions",
    description: "Nothing was read. Grant the read-only scopes listed under Access, then run again.",
  },
  rate_limited: {
    title: "Azure DevOps rate limited the run",
    description: "The run stopped before reading the full organisation. Run again after a short wait.",
  },
  run_budget_reached: {
    title: "The Azure DevOps run stopped at its time budget",
    description: "The run stopped before reading the full organisation. Run again to continue collection.",
  },
  unavailable: {
    title: "Azure DevOps could not be reached",
    description: "Nothing was read. Run again; connection health shows when Azure DevOps answers.",
  },
};

export const NOT_COVERED_REASON_LABELS: Record<AzureDevopsNotCoveredReason, string> = {
  undecided: "Not decided",
  no_longer_accessible: "No longer accessible",
  disabled: "Disabled",
  in_maintenance: "In maintenance",
  renamed: "Renamed",
  no_production_branch: "No production branch",
};

export const PR_VERDICT_LABELS: Record<AzureDevopsPrVerdict, string> = {
  approved: "Approved by an independent reviewer",
  emergency_retro_approved: "Emergency change retrospectively approved in time",
  creator_only_approval: "Approved only by its creator",
  group_only_approval: "Approved only by a group reviewer",
  unapproved: "Completed without an independent approval",
  rejected_by_reviewer: "Completed despite a reviewer rejection",
  emergency_past_deadline: "Emergency change missed its retrospective approval deadline",
  emergency_inside_window: "Emergency change awaiting retrospective approval",
  retro_approver_unverifiable: "Retrospective approver independence could not be verified",
  missing_emergency_label_setting: "Emergency change label is not set yet",
  missing_retro_approval_time_setting: "Retrospective approval window is not set yet",
  labels_unreadable: "Pull request labels could not be read",
  invalid_status_or_target_branch: "Pull request status or target branch did not match",
  missing_required_fields: "Required pull request fields were missing",
};

const EMERGENCY_VERDICTS: ReadonlySet<AzureDevopsPrVerdict> = new Set([
  "emergency_retro_approved",
  "emergency_past_deadline",
  "emergency_inside_window",
  "retro_approver_unverifiable",
  "missing_emergency_label_setting",
  "missing_retro_approval_time_setting",
]);

/** Matches `Members(ADMINISTER)` on all `/api/connectors/azure-devops*` routes. */
export function canAdministerAzureDevOps(access: WorkspaceAccess): boolean {
  return meets(access, "workspace_administration:workspace");
}

/** Matches `Members(READ_TESTS)` on `GET /api/test-catalog/{ruleId}`. */
export function canReadAzureDevOpsTests(access: WorkspaceAccess): boolean {
  return meets(access, "contribution:own_controls | test_settings:workspace");
}

/** Matches `Members(SET_TEST_SETTINGS)` on `PUT /api/test-catalog/{ruleId}/settings/{parameter}`. */
export function canChangeEmergencySettings(access: WorkspaceAccess): boolean {
  return reachesSection(access, "changeTestSettings");
}

export function requiresTenantAndClient(authKind: AzureDevopsAuthKind | null): boolean {
  return authKind === "entra_client_secret" || authKind === "entra_client_certificate";
}

export function isManagedIdentity(authKind: AzureDevopsAuthKind | null): boolean {
  return authKind === "entra_managed_identity";
}

/** Validates an Azure DevOps Services organisation name (1-49 ASCII letters/digits/hyphens). */
export function isValidOrganization(raw: string): boolean {
  const value = raw.trim();
  if (value.length === 0 || value.length > 49) return false;
  return /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(value);
}

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DOMAIN_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

export function isValidGuid(raw: string): boolean {
  return GUID_RE.test(raw.trim());
}

export function isValidDnsDomain(raw: string): boolean {
  const value = raw.trim();
  if (value.length === 0 || value.length > 253 || !value.includes(".")) return false;
  return value.split(".").every((label) => DOMAIN_LABEL_RE.test(label));
}

export function isValidTenantId(raw: string): boolean {
  return isValidGuid(raw) || isValidDnsDomain(raw);
}

export function isValidApproverId(raw: string): boolean {
  const value = raw.trim();
  if (isValidGuid(value)) return true;
  const at = value.indexOf("@");
  if (at <= 0 || at !== value.lastIndexOf("@")) return false;
  const local = value.slice(0, at);
  const domain = value.slice(at + 1);
  if (local.length > 64 || !/^[\x21-\x7e]+$/.test(local) || /[:"\\,()<> ;]/.test(local)) return false;
  return isValidDnsDomain(domain);
}

export function repoFullName(repo: Pick<AzureDevopsRepository, "projectName" | "name">): string {
  return `${repo.projectName}/${repo.name}`;
}

export function shortBranch(ref: string | null): string {
  if (!ref) return "";
  return ref.startsWith("refs/heads/") ? ref.slice("refs/heads/".length) : ref;
}

export function notCoveredReasonText(reasons: readonly AzureDevopsNotCoveredReason[]): string {
  return reasons.map((reason) => NOT_COVERED_REASON_LABELS[reason]).join(", ");
}

/** Shows unset emergency-change settings explicitly as "Not set yet", never as a default. */
export function emergencySettingValueText(setting: TestSetting): string {
  if (setting.current.state === "unset") return "Not set yet";
  return stateValueText(setting.current);
}

/** Selects the two emergency-change settings (`emergency_label`, `retrospective_approval_days`). */
export function pickEmergencySettings(settings: readonly TestSetting[]): TestSetting[] {
  const byKey = new Map(settings.map((setting) => [setting.key, setting]));
  const picked: TestSetting[] = [];
  for (const key of EMERGENCY_SETTING_KEYS) {
    const found = byKey.get(key);
    if (found) picked.push(found);
  }
  return picked;
}

export function filterEmergencyPullRequests(run: AzureDevopsRun | null): AzureDevopsPrReceipt[] {
  if (!run) return [];
  return run.receipt.prReceipts.filter(
    (receipt) =>
      receipt.emergencyLabelMatched != null
      || receipt.retrospectiveApproval != null
      || EMERGENCY_VERDICTS.has(receipt.verdict),
  );
}

export function normalizeCheckResult(value: string): CheckResult {
  if (value === "passed" || value === "failed" || value === "insufficient_evidence" || value === "not_applicable") {
    return value;
  }
  return "insufficient_evidence";
}

export type AzureDevOpsTestRow = {
  ruleId: string;
  title: string;
  result: CheckResult;
  coverage: Coverage | null;
  targetCount: number;
  finishedAt: string | null;
  checkId: string | null;
};

const OUTCOME_PRIORITY: readonly CheckResult[] = [
  "failed",
  "insufficient_evidence",
  "passed",
  "not_applicable",
  "not_run",
];

function summarizeChecks(checks: readonly AzureDevopsRunCheck[]): {
  result: CheckResult;
  coverage: Coverage;
  checkId: string | null;
} {
  let worst: CheckResult = "not_run";
  let representative: AzureDevopsRunCheck | undefined;
  for (const candidate of OUTCOME_PRIORITY) {
    const match = checks.find((check) => normalizeCheckResult(check.outcome) === candidate);
    if (match) {
      worst = candidate;
      representative = match;
      break;
    }
  }
  const hasUnknown = checks.some((check) => check.coverage === "unknown");
  const hasPartial = checks.some((check) => check.coverage === "partial");
  const coverage: Coverage = hasUnknown ? "not_assessed" : hasPartial ? "partial" : "covered";
  return { result: worst, coverage, checkId: representative?.checkId ?? null };
}

/** Builds the 11-row Tests table from the latest Azure DevOps run. */
export function buildAzureDevOpsTestRows(run: AzureDevopsRun | null): AzureDevOpsTestRow[] {
  const byRule = new Map<string, AzureDevopsRunCheck[]>();
  for (const check of run?.checks ?? []) {
    const existing = byRule.get(check.ruleId);
    if (existing) existing.push(check);
    else byRule.set(check.ruleId, [check]);
  }
  return AZURE_DEVOPS_RULES.map((rule) => {
    const checks = byRule.get(rule.ruleId) ?? [];
    if (!run || checks.length === 0) {
      return {
        ruleId: rule.ruleId,
        title: rule.title,
        result: "not_run",
        coverage: null,
        targetCount: 0,
        finishedAt: null,
        checkId: null,
      };
    }
    const summary = summarizeChecks(checks);
    return {
      ruleId: rule.ruleId,
      title: rule.title,
      result: summary.result,
      coverage: summary.coverage,
      targetCount: checks.length,
      finishedAt: run.finishedAt,
      checkId: summary.checkId,
    };
  });
}

export function distinctProjectCount(repositories: readonly AzureDevopsRepository[]): number {
  return new Set(repositories.map((repo) => repo.projectId)).size;
}

export function runFailureDetails(failure: string | null): { title: string; description: string } | null {
  if (!failure) return null;
  return RUN_FAILURES[failure] ?? {
    title: "The latest Azure DevOps run failed",
    description: "Nothing was read. Check Setup check and run again.",
  };
}

export function connectErrorMessage(error: unknown): string {
  const conflict = parseOrganizationConflict(error);
  if (conflict) {
    return `This workspace is already connected to organisation ${conflict.connectedOrganization}. Disconnect it before connecting ${conflict.requestedOrganization}.`;
  }
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "azure_devops_not_configured":
        return "Azure DevOps credentials are not configured on this server.";
      case "collection_paused":
        return "Collection is paused until an administrator confirms this restored installation.";
      case "credential_unreadable":
        return "The server could not read the configured Azure DevOps credential file.";
      case "invalid_credential_secret":
      case "credential_refused":
        return "Azure DevOps refused the server's configured credential.";
      case "missing_permission":
        return "The Azure DevOps credential lacks permission to list projects in this organisation.";
      case "invalid_organization":
        return "Enter a valid Azure DevOps organisation name (letters, numbers and hyphens, up to 49 characters).";
      case "tenant_and_client_required":
        return "Enter both the Microsoft Entra tenant ID and application (client) ID.";
      case "invalid_tenant_id":
        return "Enter a valid Microsoft Entra tenant GUID or verified domain name.";
      case "invalid_client_id":
        return "Enter a valid Microsoft Entra application (client) ID GUID.";
      case "managed_identity_config_is_operator_only":
        return "Managed identity settings come from the server environment and cannot be overridden here.";
      case "invalid_schedule_interval":
        return "Enter a whole number of hours from 1 to 168.";
      case "invalid_auditing_policy_confirmed":
        return "Auditing confirmation was not accepted by the server.";
      case "azure_devops_rate_limited":
        return "Azure DevOps rate limited the verification request. Wait a moment and try again.";
      case "azure_devops_unavailable":
        return "Azure DevOps could not be reached. Try again.";
      case "connector_disconnected":
        return "The connection changed while verifying. Refresh and try again.";
      default:
        break;
    }
    if (error.status === 404) return "Azure DevOps cannot be connected in this workspace.";
    if (error.status === 429) return "Azure DevOps rate limited the verification request. Try again shortly.";
    if (error.status === 502) return "Azure DevOps could not be reached. Try again.";
  }
  return "Azure DevOps could not be connected. Try again.";
}

export function runNowErrorMessage(error: unknown): string {
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "azure_devops_run_in_progress":
        return "A run is already in progress.";
      case "connector_disconnected":
        return "Azure DevOps is disconnected.";
      case "azure_devops_not_configured":
        return "Azure DevOps is not configured on this server.";
      case "collection_paused":
        return "Collection is paused until an administrator confirms this restored installation.";
      default:
        break;
    }
    if (error.status === 404) return "No Azure DevOps connection exists for this workspace.";
  }
  return "The Azure DevOps check could not run.";
}

export function scheduleErrorMessage(error: unknown): string {
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "connector_disconnected":
        return "Azure DevOps is disconnected.";
      case "invalid_schedule_interval":
        return "Enter a whole number of hours from 1 to 168.";
      case "invalid_auditing_policy_confirmed":
        return "The auditing confirmation could not be saved.";
      default:
        break;
    }
    if (error.status === 404) return "No Azure DevOps connection exists for this workspace.";
  }
  return "The schedule could not be saved. Try again.";
}

export function disconnectErrorMessage(error: unknown): string {
  if (error instanceof ControlApiError && error.status === 404) {
    return "Azure DevOps is already disconnected.";
  }
  return "Azure DevOps could not be disconnected. Try again.";
}

export function repositoryDecisionErrorMessage(error: unknown): string {
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "invalid_production_branch":
        return "Enter a valid Git branch name or refs/heads/ ref.";
      case "out_of_scope_reason_required":
        return "Enter a reason for marking this repository out of scope.";
      case "out_of_scope_reason_too_long":
        return `Use up to ${REASON_LIMIT.toLocaleString("en-US")} characters.`;
      case "connector_disconnected":
        return "Azure DevOps is disconnected. Reconnect before changing repository decisions.";
      default:
        break;
    }
    if (error.status === 404) return "This repository was not found in the workspace.";
  }
  return "The repository decision could not be saved. Try again.";
}

export type RetroApprovalError = {
  field?: "approverAdoId" | "reason" | "pullRequestId";
  message: string;
};

export function retrospectiveApprovalError(error: unknown): RetroApprovalError {
  const rejection = parseRetrospectiveApproverRejection(error);
  if (rejection) {
    return { field: "approverAdoId", message: rejection.message };
  }
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "invalid_retrospective_approval":
        return { field: "pullRequestId", message: "Choose a repository and enter a positive pull request number." };
      case "invalid_retrospective_approval_reason":
        return { field: "reason", message: `Enter a reason up to ${REASON_LIMIT.toLocaleString("en-US")} characters.` };
      case "connector_disconnected":
        return { message: "Azure DevOps is disconnected. Reconnect before recording retrospective approvals." };
      default:
        break;
    }
    if (error.status === 404) {
      return { message: "The repository or connection was not found in this workspace." };
    }
  }
  return { message: "The retrospective approval could not be recorded. Try again." };
}
