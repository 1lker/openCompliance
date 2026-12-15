import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { WorkspaceView } from "../workspace-session/types";
import type { ConnectorProvider } from "./transport";

export type ConnectorCategory = "cloud" | "identity" | "code" | "devices" | "people" | "security";

export const CONNECTOR_CATEGORY_ORDER: readonly ConnectorCategory[] = [
  "cloud",
  "identity",
  "code",
  "devices",
  "people",
  "security",
];

export const CONNECTOR_CATEGORY_LABELS: Record<ConnectorCategory, string> = {
  cloud: "Cloud & hosting",
  identity: "Identity & workspace",
  code: "Code & delivery",
  devices: "Devices",
  people: "People & HR",
  security: "Security & ops",
};

type ProviderDisplay = {
  /** The provider's name, as operators say it. */
  label: string;
  /** What the provider's selected resources are. */
  resources: string;
  /** Which operational category this connector belongs to in the directory filter. */
  category: ConnectorCategory;
  /**
   * Where an operator connects it: its workspace view and screen href (null when it has no
   * standalone screen yet), and its section of the setup guide as GitHub anchors the heading
   * (null while the guide has no section for it, so the link opens the guide's top).
   */
  setup: { view: WorkspaceView | null; href: string | null; label: string; guideAnchor: string | null };
  /**
   * Short reason shown on Tests when this provider's test is disabled; omit for standard
   * connectors, which read `<label> is not connected`.
   */
  disabledTestReason?: string;
  /**
   * Guidance shown on a control's Automated test section when this source is not connected;
   * omit for standard connectors.
   */
  connectControlPrompt?: string;
};

function connectorSetup(view: WorkspaceView, label: string, guideAnchor: string | null): ProviderDisplay["setup"] {
  return { view, href: workspaceHref(view), label, guideAnchor };
}

/** What the Connectors page says of a connector the server does not set up for this workspace. */
export const NOT_ENABLED = "Not connected";

/**
 * Everything a screen shows about a provider. Typed over the contract's provider list, so a provider
 * added to the API without an entry here fails the type check in this one place.
 */
export const providerDisplay: Record<ConnectorProvider, ProviderDisplay> = {
  github: {
    label: "GitHub",
    resources: "Repositories",
    category: "code",
    setup: connectorSetup("github", "Open GitHub connection", "github-app-setup"),
  },
  google_workspace: {
    label: "Google Workspace",
    resources: "Customer and users",
    category: "identity",
    setup: connectorSetup("google-workspace", "Open Google Workspace", "google-workspace-setup"),
  },
  google_cloud: {
    label: "Google Cloud",
    resources: "Projects",
    category: "cloud",
    setup: connectorSetup("google-cloud", "Open Google Cloud", "google-cloud-setup"),
  },
  slack: {
    label: "Slack",
    resources: "Workspace",
    category: "identity",
    setup: connectorSetup("slack", "Open Slack", "slack-setup"),
  },
  email_domain: {
    label: "Email domains",
    resources: "Domains",
    category: "security",
    setup: connectorSetup("email-domains", "Open Email domains", "email-domain-setup"),
  },
  azure: {
    label: "Azure",
    resources: "Subscriptions",
    category: "cloud",
    setup: connectorSetup("azure", "Open Azure connection", "azure-setup"),
  },
  aws: {
    label: "AWS",
    resources: "Account and Regions",
    category: "cloud",
    setup: connectorSetup("aws", "Open AWS account", "aws-account-setup"),
  },
  entra: {
    label: "Microsoft Entra ID",
    resources: "Tenant",
    category: "identity",
    setup: connectorSetup("entra", "Open Entra connection", "microsoft-entra-id-setup"),
  },
  okta: {
    label: "Okta",
    resources: "Org",
    category: "identity",
    setup: connectorSetup("okta", "Open Okta", "okta-setup"),
  },
  rippling: {
    label: "Rippling",
    resources: "Company",
    category: "people",
    setup: connectorSetup("rippling", "Open Rippling", "rippling-setup"),
  },
  jumpcloud: {
    label: "JumpCloud",
    resources: "Organization",
    category: "identity",
    setup: connectorSetup("jumpcloud", "Open JumpCloud", "jumpcloud-setup"),
  },
  supabase: {
    label: "Supabase",
    resources: "Organization and projects",
    category: "cloud",
    setup: connectorSetup("supabase", "Open Supabase", "supabase-setup"),
  },
  vercel: {
    label: "Vercel",
    resources: "Team",
    category: "cloud",
    setup: connectorSetup("vercel", "Open Vercel", "vercel-setup"),
  },
  cloudflare: {
    label: "Cloudflare",
    resources: "Account and zones",
    category: "cloud",
    setup: connectorSetup("cloudflare", "Open Cloudflare", "cloudflare-setup"),
  },
  netlify: {
    label: "Netlify",
    resources: "Team",
    category: "cloud",
    setup: connectorSetup("netlify", "Open Netlify", "netlify-setup"),
  },
  heroku: {
    label: "Heroku",
    resources: "Account",
    category: "cloud",
    setup: connectorSetup("heroku", "Open Heroku", "heroku-setup"),
  },
  render: {
    label: "Render",
    resources: "Workspace",
    category: "cloud",
    setup: connectorSetup("render", "Open Render", "render-setup"),
  },
  digitalocean: {
    label: "DigitalOcean",
    resources: "Team",
    category: "cloud",
    setup: connectorSetup("digitalocean", "Open DigitalOcean", "digitalocean-setup"),
  },
  mongodb_atlas: {
    label: "MongoDB Atlas",
    resources: "Organization",
    category: "cloud",
    setup: connectorSetup("mongodb-atlas", "Open MongoDB Atlas", "mongodb-atlas-setup"),
  },
  intune: {
    label: "Microsoft Intune",
    resources: "Tenant",
    category: "devices",
    setup: connectorSetup("intune", "Open Microsoft Intune", "microsoft-intune-setup"),
  },
  jamf_pro: {
    label: "Jamf Pro",
    resources: "Server",
    category: "devices",
    setup: connectorSetup("jamf-pro", "Open Jamf Pro", "jamf-pro-setup"),
  },
  kandji: {
    label: "Kandji (Iru)",
    resources: "Tenant",
    category: "devices",
    setup: connectorSetup("kandji", "Open Kandji (Iru)", "kandji-iru-setup"),
  },
  azure_devops: {
    label: "Azure DevOps",
    resources: "Organization and repositories",
    category: "code",
    setup: connectorSetup("azure-devops", "Open Azure DevOps", "azure-devops-services-setup"),
  },
  bitbucket: {
    label: "Bitbucket Cloud",
    resources: "Workspace and repositories",
    category: "code",
    setup: connectorSetup("bitbucket", "Open Bitbucket Cloud", "bitbucket-cloud-setup"),
  },
  gitlab: {
    label: "GitLab",
    resources: "Instance and projects",
    category: "code",
    setup: connectorSetup("gitlab", "Open GitLab", "gitlab-setup"),
  },
  crowdstrike_falcon: {
    label: "CrowdStrike Falcon",
    resources: "Tenant",
    category: "security",
    setup: connectorSetup("crowdstrike-falcon", "Open CrowdStrike Falcon", "crowdstrike-falcon-setup"),
  },
  microsoft_defender_endpoint: {
    label: "Microsoft Defender for Endpoint",
    resources: "Tenant",
    category: "security",
    setup: connectorSetup(
      "microsoft-defender-endpoint",
      "Open Microsoft Defender for Endpoint",
      "microsoft-defender-for-endpoint-setup",
    ),
  },
  datadog: {
    label: "Datadog",
    resources: "Site",
    category: "security",
    setup: connectorSetup("datadog", "Open Datadog", "datadog-setup"),
  },
  knowbe4: {
    label: "KnowBe4",
    resources: "Account",
    category: "people",
    setup: connectorSetup("knowbe4", "Open KnowBe4", "knowbe4-setup"),
  },
  onepassword: {
    label: "1Password",
    resources: "Account",
    category: "identity",
    setup: connectorSetup("onepassword", "Open 1Password", "1password-setup"),
  },
  pagerduty: {
    label: "PagerDuty",
    resources: "Account and services",
    category: "security",
    setup: connectorSetup("pagerduty", "Open PagerDuty", "pagerduty-setup"),
  },
  bamboohr: {
    label: "BambooHR",
    resources: "Company",
    category: "people",
    setup: connectorSetup("bamboohr", "Open BambooHR", "bamboohr-setup"),
  },
  deel: {
    label: "Deel",
    resources: "Organization",
    category: "people",
    setup: connectorSetup("deel", "Open Deel", "deel-setup"),
  },
  jira: {
    label: "Jira Cloud",
    resources: "Site and projects",
    category: "code",
    setup: connectorSetup("jira", "Open Jira Cloud", "jira-cloud-setup"),
  },
  linear: {
    label: "Linear",
    resources: "Workspace and teams",
    category: "code",
    setup: connectorSetup("linear", "Open Linear", "linear-setup"),
  },
  snyk: {
    label: "Snyk",
    resources: "Organizations and repositories",
    category: "security",
    setup: connectorSetup("snyk", "Open Snyk", "snyk-setup"),
  },
  sophos_central: {
    label: "Sophos Central",
    resources: "Endpoints",
    category: "security",
    setup: { view: null, href: null, label: "Open setup guide", guideAnchor: "sophos-central-setup" },
  },
  snowflake: {
    label: "Snowflake",
    resources: "Account and users",
    category: "cloud",
    setup: { view: null, href: null, label: "Open setup guide", guideAnchor: "snowflake-setup" },
  },
  tenable_vm: {
    label: "Tenable VM",
    resources: "Assets and vulnerability findings",
    category: "security",
    setup: { view: null, href: null, label: "Open setup guide", guideAnchor: "tenable-vulnerability-management-setup" },
  },
  qualys_vmdr: {
    label: "Qualys VMDR",
    resources: "Hosts and vulnerability detections",
    category: "security",
    setup: { view: null, href: null, label: "Open setup guide", guideAnchor: "qualys-vmdr-setup" },
  },
  fleet: {
    label: "Fleet",
    resources: "Hosts and disk encryption",
    category: "devices",
    setup: { view: null, href: null, label: "Open setup guide", guideAnchor: "fleet-setup" },
  },
  people_joins: {
    label: "People joins",
    resources: "HR roster, screening and training imports",
    category: "people",
    setup: connectorSetup("people-joins", "Open People joins", "people-joins-setup"),
    disabledTestReason: "Needs HR roster and imports",
    connectControlPrompt: "Connect an HR system and import records to run this test.",
  },
};

/** Whether the signed-in member has capability to open this connector's setup screen. */
export function canOpenProviderSetup(access: WorkspaceAccess, provider: string | null | undefined): boolean {
  if (access.role !== "operator" || !provider || !Object.hasOwn(providerDisplay, provider)) return false;
  const view = providerDisplay[provider as ConnectorProvider].setup.view;
  return view !== null && !lacksViewCapability(access, view);
}

/** The connector whose own screen is at this address; that screen's title carries the connector's mark. */
export function providerOfScreen(href: string): ConnectorProvider | undefined {
  return (Object.keys(providerDisplay) as ConnectorProvider[]).find((provider) => providerDisplay[provider].setup.href === href);
}
