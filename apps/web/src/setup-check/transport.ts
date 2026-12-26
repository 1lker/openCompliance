import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { sameAccess } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { isRecord, isTimestamp } from "../shared/decoders";

export type SetupProbe = components["schemas"]["Probe"];
export type SetupCheckResult = Omit<components["schemas"]["SetupCheck"], "access"> & { access: WorkspaceAccess };
export type ProbeId = SetupProbe["id"];
export type ProbeStatus = SetupProbe["status"];

export class SetupCheckScopeError extends Error {}

const probeIds = new Set<string>([
  "oidc_discovery", "oidc_acr", "github_app", "github_workspace", "google_client", "google_workspace",
  "google_cloud", "prowler_workspace", "azure_connection", "azure_workspace", "aws_account",
  "entra_connection", "entra_workspace", "okta_connection", "okta_workspace", "rippling_connection", "rippling_workspace",
  "jumpcloud_connection", "jumpcloud_workspace",
  "supabase_connection", "supabase_workspace", "vercel_connection", "vercel_workspace",
  "cloudflare_connection", "cloudflare_workspace", "netlify_connection", "netlify_workspace",
  "render_connection", "render_workspace", "digitalocean_connection", "digitalocean_workspace",
  "mongodb_atlas_connection", "mongodb_atlas_workspace",
  "intune_connection", "intune_workspace", "jamf_pro_connection", "jamf_pro_workspace",
  "kandji_connection", "kandji_workspace",
  "azure_devops_connection", "azure_devops_workspace", "bitbucket_connection", "bitbucket_workspace", "gitlab_connection", "gitlab_workspace",
  "crowdstrike_falcon_connection", "crowdstrike_falcon_workspace",
  "microsoft_defender_endpoint_connection", "microsoft_defender_endpoint_workspace",
  "datadog_connection", "datadog_workspace",
  "knowbe4_connection", "knowbe4_workspace",
  "onepassword_connection", "onepassword_workspace",
  "pagerduty_connection", "pagerduty_workspace",
  "bamboohr_connection", "bamboohr_workspace",
  "deel_connection", "deel_workspace",
  "jira_connection", "jira_workspace", "linear_connection", "linear_workspace",
  "snyk_connection", "snyk_workspace",
  "sophos_central_connection", "sophos_central_workspace",
  "snowflake_connection", "snowflake_workspace",
  "tenable_vm_connection", "tenable_vm_workspace",
  "qualys_vmdr_connection", "qualys_vmdr_workspace",
  "fleet_connection", "fleet_workspace",
  "personio_connection", "personio_workspace",
  "hibob_connection", "hibob_workspace",
  "auth0_connection", "auth0_workspace",
  "tailscale_connection", "tailscale_workspace",
  "sentinelone_connection", "sentinelone_workspace",
  "oci_connection", "oci_workspace",
  "anthropic_connection", "anthropic_workspace",
  "openai_connection", "openai_workspace",
  "clerk_connection", "clerk_workspace", "doppler_connection", "doppler_workspace",
  "hetzner_connection", "hetzner_workspace", "terraform_connection", "terraform_workspace",
  "kubernetes_connection", "kubernetes_workspace",
  "sentry_connection", "sentry_workspace",
  "posthog_connection", "posthog_workspace",
  "notion_connection", "notion_workspace",
  "confluence_connection", "confluence_workspace",
  "zendesk_connection", "zendesk_workspace",
  "tls_certificate", "evidence_directory", "malware_scanner", "nightly_backup", "clock_skew", "database_role", "active_operator",
]);
const probeStatuses = new Set<string>(["ok", "warning", "failed", "skipped"]);
const nextSteps = new Set<string>(["fix_failed_probes", "open_github_connection", "enable_connector", "open_evidence"]);

function optionalNumber(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value === "number" && Number.isSafeInteger(value)) return value;
  throw new Error("Invalid setup check measurement");
}

function decodeProbe(value: unknown): SetupProbe {
  if (!isRecord(value) || typeof value.id !== "string" || !probeIds.has(value.id)
    || typeof value.status !== "string" || !probeStatuses.has(value.status)
    || typeof value.code !== "string" || (value.hint !== undefined && typeof value.hint !== "string")
    || (value.expiresAt !== undefined && !isTimestamp(value.expiresAt))
    || (value.lastBackupAt !== undefined && !isTimestamp(value.lastBackupAt))
    || (value.signaturesMadeAt !== undefined && !isTimestamp(value.signaturesMadeAt))) {
    throw new Error("Invalid setup check probe");
  }
  return {
    id: value.id as ProbeId,
    status: value.status as ProbeStatus,
    code: value.code,
    hint: value.hint as string | undefined,
    expiresAt: value.expiresAt as string | undefined,
    lastBackupAt: value.lastBackupAt as string | undefined,
    signaturesMadeAt: value.signaturesMadeAt as string | undefined,
    clockSkewSeconds: optionalNumber(value.clockSkewSeconds),
    freeMebibytes: optionalNumber(value.freeMebibytes),
  };
}

// The server bounds every probe, so the request needs no timeout of its own.
export async function loadSetupCheck(access: WorkspaceAccess, signal: AbortSignal): Promise<SetupCheckResult> {
  const response = await fetch("/api/workspace/setup-check", { cache: "no-store", signal });
  if (!response.ok) throw new ApiError(response.status);
  let payload: unknown;
  try {
    payload = JSON.parse(await response.text());
  } catch {
    throw new SetupCheckScopeError();
  }
  if (!isRecord(payload)) throw new SetupCheckScopeError();
  let responseAccess: WorkspaceAccess;
  try {
    responseAccess = decodeWorkspaceAccess(payload.access);
  } catch {
    throw new SetupCheckScopeError();
  }
  if (!sameAccess(access, responseAccess)) throw new SetupCheckScopeError();
  if (!isTimestamp(payload.checkedAt)
    || typeof payload.ready !== "boolean" || !Array.isArray(payload.probes)
    || typeof payload.nextStep !== "string" || !nextSteps.has(payload.nextStep)) {
    throw new Error("Invalid setup check");
  }
  return {
    access: responseAccess,
    checkedAt: payload.checkedAt,
    ready: payload.ready,
    probes: payload.probes.map(decodeProbe),
    nextStep: payload.nextStep as SetupCheckResult["nextStep"],
  };
}
