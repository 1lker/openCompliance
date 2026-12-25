import { vendorMarks, type MarkRef } from "./manifest";

/** The connector whose mark a catalog vendor shares, by catalog ID. */
const connectorMarkIds: Readonly<Record<string, string>> = {
  github: "github",
  slack: "slack",
  "google-workspace": "google_workspace",
  "google-cloud": "google_cloud",
  "microsoft-azure": "azure",
  "amazon-web-services": "aws",
  "microsoft-entra-id": "entra",
  okta: "okta",
  clerk: "clerk",
  doppler: "doppler",
  hetzner: "hetzner",
  "hcp-terraform": "terraform",
  rippling: "rippling",
  jumpcloud: "jumpcloud",
  supabase: "supabase",
  vercel: "vercel",
  cloudflare: "cloudflare",
  netlify: "netlify",
  render: "render",
  digitalocean: "digitalocean",
  "mongodb-atlas": "mongodb_atlas",
  "microsoft-intune": "intune",
  jamf: "jamf_pro",
  kandji: "kandji",
  "azure-devops": "azure_devops",
  bitbucket: "bitbucket",
  gitlab: "gitlab",
  crowdstrike: "crowdstrike_falcon",
  "microsoft-defender-for-endpoint": "microsoft_defender_endpoint",
  datadog: "datadog",
  knowbe4: "knowbe4",
  "1password": "onepassword",
  pagerduty: "pagerduty",
  bamboohr: "bamboohr",
  deel: "deel",
  atlassian: "jira",
  linear: "linear",
  snyk: "snyk",
  sophos: "sophos_central",
  snowflake: "snowflake",
  tenable: "tenable_vm",
  qualys: "qualys_vmdr",
};

/**
 * The mark for a catalog vendor ID, or `null` when the manifest carries no logo for it. Checks connector-backed
 * catalog vendors first, then standalone vendor marks. A vendor with no mark shows no placeholder.
 */
export function vendorMark(catalogVendorId: string | null | undefined): MarkRef | null {
  if (!catalogVendorId) return null;
  const id = catalogVendorId.trim().toLowerCase();
  if (!id) return null;
  if (Object.hasOwn(connectorMarkIds, id)) return { kind: "connector", id: connectorMarkIds[id]! };
  if (Object.hasOwn(vendorMarks, id)) return { kind: "vendor", id };
  return null;
}
