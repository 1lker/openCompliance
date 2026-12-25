import { translate } from "../i18n/workspaceAdmin";
import type { AccessGrant } from "./definition";

// Preserve the roles and SQL identifiers administrators need to find in the provider.
const grantKeys = new Map([
  ["Claude Console Admin API key", "anthropic"],
  ["Organization Administration: Read", "openai"],
  ["Clerk instance secret key", "clerk"],
  ["Doppler Audit token", "dopplerAudit"],
  ["Service account token: View Service Accounts and their API tokens", "dopplerServiceAccounts"],
  ["Read permission on the project", "hetzner"],
  ["Terraform project access: Read, with runs Read", "terraformWorkspaces"],
  ["Terraform organization member", "terraformMember"],
  ["Observer", "fleet"],
  ["personio:persons:read", "personio"],
  ["root.email", "hibobEmail"],
  ["internal.lifecycleStatus", "hibobLifecycle"],
  ["work.startDate", "hibobStart"],
  ["internal.terminationDate", "hibobTermination"],
  ["read:mfa_policies", "auth0Policies"],
  ["read:guardian_factors", "auth0Factors"],
  ["devices:core:read", "tailscale"],
  ["Viewer", "sentinelone"],
  ["Service Principal Read-Only", "sophos"],
  ["Basic [16] + Can View on All Assets", "tenableAssets"],
  ["Basic [16] + Can View [16] on Scans", "tenableScans"],
  ["Reader (API access; never Auditor)", "qualys"],
  ["SNOWFLAKE.SECURITY_VIEWER", "snowflakeSecurity"],
  ["USAGE on warehouse", "snowflakeUsage"],
]);

export function grantLabel(permission: string): string {
  const key = grantKeys.get(permission);
  return key ? translate(`grants.${key}.label`) : permission;
}

export function grantPurpose({ permission, purpose }: AccessGrant): string {
  const key = grantKeys.get(permission);
  if (!key) return purpose;
  const path = `grants.${key}.purpose`;
  // A newer server may require different access. Never replace its explanation with an older one.
  return purpose === translate(path, { lng: "en" }) ? translate(path) : purpose;
}
