import { workspaceHref } from "../routes/paths";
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
   * Where an operator connects it: its screen in the app (null when it has no standalone screen yet),
   * and its section of the setup guide as GitHub anchors the heading (null while the guide has no section
   * for it, so the link opens the guide's top).
   */
  setup: { href: string | null; label: string; guideAnchor: string | null };
};

/** What the Connectors page says of a connector the server does not set up for this workspace. */
export const NOT_ENABLED = "Not enabled on this server";

/**
 * Everything a screen shows about a provider. Typed over the contract's provider list, so a provider
 * added to the API without an entry here fails the type check in this one place.
 */
export const providerDisplay: Record<ConnectorProvider, ProviderDisplay> = {
  github: {
    label: "GitHub",
    resources: "Repositories",
    category: "code",
    setup: { href: workspaceHref("github"), label: "Open GitHub connection", guideAnchor: "github-app-setup" },
  },
  google_workspace: {
    label: "Google Workspace",
    resources: "Customer and users",
    category: "identity",
    setup: { href: workspaceHref("google-workspace"), label: "Open Google Workspace", guideAnchor: "google-workspace-setup" },
  },
  google_cloud: {
    label: "Google Cloud",
    resources: "Projects",
    category: "cloud",
    setup: { href: workspaceHref("google-cloud"), label: "Open Google Cloud", guideAnchor: "google-cloud-setup" },
  },
  slack: {
    label: "Slack",
    resources: "Workspace",
    category: "identity",
    setup: { href: workspaceHref("slack"), label: "Open Slack", guideAnchor: "slack-setup" },
  },
  email_domain: {
    label: "Email domains",
    resources: "Domains",
    category: "security",
    setup: { href: workspaceHref("email-domains"), label: "Open Email domains", guideAnchor: "email-domain-setup" },
  },
  azure: {
    label: "Azure",
    resources: "Subscriptions",
    category: "cloud",
    setup: { href: workspaceHref("azure"), label: "Open Azure connection", guideAnchor: "azure-setup" },
  },
  aws: {
    label: "AWS",
    resources: "Account and Regions",
    category: "cloud",
    setup: { href: workspaceHref("aws"), label: "Open AWS account", guideAnchor: "aws-account-setup" },
  },
  entra: {
    label: "Microsoft Entra ID",
    resources: "Tenant",
    category: "identity",
    setup: { href: workspaceHref("entra"), label: "Open Entra connection", guideAnchor: "microsoft-entra-id-setup" },
  },
  okta: {
    label: "Okta",
    resources: "Org",
    category: "identity",
    setup: { href: workspaceHref("okta"), label: "Open Okta", guideAnchor: "okta-setup" },
  },
  rippling: {
    label: "Rippling",
    resources: "Company",
    category: "people",
    setup: { href: workspaceHref("rippling"), label: "Open Rippling", guideAnchor: "rippling-setup" },
  },
  jumpcloud: {
    label: "JumpCloud",
    resources: "Organization",
    category: "identity",
    setup: { href: workspaceHref("jumpcloud"), label: "Open JumpCloud", guideAnchor: "jumpcloud-setup" },
  },
  supabase: {
    label: "Supabase",
    resources: "Organization and projects",
    category: "cloud",
    setup: { href: workspaceHref("supabase"), label: "Open Supabase", guideAnchor: "supabase-setup" },
  },
  vercel: {
    label: "Vercel",
    resources: "Team",
    category: "cloud",
    setup: { href: workspaceHref("vercel"), label: "Open Vercel", guideAnchor: "vercel-setup" },
  },
  cloudflare: {
    label: "Cloudflare",
    resources: "Account and zones",
    category: "cloud",
    setup: { href: workspaceHref("cloudflare"), label: "Open Cloudflare", guideAnchor: "cloudflare-setup" },
  },
  netlify: {
    label: "Netlify",
    resources: "Team",
    category: "cloud",
    setup: { href: workspaceHref("netlify"), label: "Open Netlify", guideAnchor: "netlify-setup" },
  },
  heroku: {
    label: "Heroku",
    resources: "Account",
    category: "cloud",
    setup: { href: workspaceHref("heroku"), label: "Open Heroku", guideAnchor: "heroku-setup" },
  },
  render: {
    label: "Render",
    resources: "Workspace",
    category: "cloud",
    setup: { href: workspaceHref("render"), label: "Open Render", guideAnchor: "render-setup" },
  },
  digitalocean: {
    label: "DigitalOcean",
    resources: "Team",
    category: "cloud",
    setup: { href: workspaceHref("digitalocean"), label: "Open DigitalOcean", guideAnchor: "digitalocean-setup" },
  },
  mongodb_atlas: {
    label: "MongoDB Atlas",
    resources: "Organization",
    category: "cloud",
    setup: { href: workspaceHref("mongodb-atlas"), label: "Open MongoDB Atlas", guideAnchor: "mongodb-atlas-setup" },
  },
  intune: {
    label: "Microsoft Intune",
    resources: "Tenant",
    category: "devices",
    setup: { href: workspaceHref("intune"), label: "Open Microsoft Intune", guideAnchor: "microsoft-intune-setup" },
  },
  jamf_pro: {
    label: "Jamf Pro",
    resources: "Server",
    category: "devices",
    setup: { href: workspaceHref("jamf-pro"), label: "Open Jamf Pro", guideAnchor: "jamf-pro-setup" },
  },
  kandji: {
    label: "Kandji (Iru)",
    resources: "Tenant",
    category: "devices",
    setup: { href: workspaceHref("kandji"), label: "Open Kandji (Iru)", guideAnchor: "kandji-iru-setup" },
  },
  azure_devops: {
    label: "Azure DevOps",
    resources: "Organization and repositories",
    category: "code",
    setup: { href: workspaceHref("azure-devops"), label: "Open Azure DevOps", guideAnchor: "azure-devops-services-setup" },
  },
  bitbucket: {
    label: "Bitbucket Cloud",
    resources: "Workspace and repositories",
    category: "code",
    setup: { href: workspaceHref("bitbucket"), label: "Open Bitbucket Cloud", guideAnchor: "bitbucket-cloud-setup" },
  },
  gitlab: {
    label: "GitLab",
    resources: "Instance and projects",
    category: "code",
    setup: { href: workspaceHref("gitlab"), label: "Open GitLab", guideAnchor: "gitlab-setup" },
  },
  crowdstrike_falcon: {
    label: "CrowdStrike Falcon",
    resources: "Tenant",
    category: "security",
    setup: { href: workspaceHref("crowdstrike-falcon"), label: "Open CrowdStrike Falcon", guideAnchor: "crowdstrike-falcon-setup" },
  },
  microsoft_defender_endpoint: {
    label: "Microsoft Defender for Endpoint",
    resources: "Tenant",
    category: "security",
    setup: {
      href: workspaceHref("microsoft-defender-endpoint"),
      label: "Open Microsoft Defender for Endpoint",
      guideAnchor: "microsoft-defender-for-endpoint-setup",
    },
  },
  datadog: {
    label: "Datadog",
    resources: "Site",
    category: "security",
    setup: { href: workspaceHref("datadog"), label: "Open Datadog", guideAnchor: "datadog-setup" },
  },
  knowbe4: {
    label: "KnowBe4",
    resources: "Account",
    category: "people",
    setup: {
      href: workspaceHref("knowbe4"),
      label: "Open KnowBe4",
      guideAnchor: "knowbe4-setup",
    },
  },
  onepassword: {
    label: "1Password",
    resources: "Account",
    category: "identity",
    setup: { href: workspaceHref("onepassword"), label: "Open 1Password", guideAnchor: "1password-setup" },
  },
  pagerduty: {
    label: "PagerDuty",
    resources: "Account and services",
    category: "security",
    setup: { href: workspaceHref("pagerduty"), label: "Open PagerDuty", guideAnchor: "pagerduty-setup" },
  },
  bamboohr: {
    label: "BambooHR",
    resources: "Company",
    category: "people",
    setup: { href: workspaceHref("bamboohr"), label: "Open BambooHR", guideAnchor: "bamboohr-setup" },
  },
  deel: {
    label: "Deel",
    resources: "Organization",
    category: "people",
    setup: { href: workspaceHref("deel"), label: "Open Deel", guideAnchor: "deel-setup" },
  },
  jira: {
    label: "Jira Cloud",
    resources: "Site and projects",
    category: "code",
    setup: { href: workspaceHref("jira"), label: "Open Jira Cloud", guideAnchor: "jira-cloud-setup" },
  },
  linear: {
    label: "Linear",
    resources: "Workspace and teams",
    category: "code",
    setup: { href: workspaceHref("linear"), label: "Open Linear", guideAnchor: "linear-setup" },
  },
  snyk: {
    label: "Snyk",
    resources: "Organizations and repositories",
    category: "security",
    setup: { href: workspaceHref("snyk"), label: "Open Snyk", guideAnchor: "snyk-setup" },
  },
  people_joins: {
    label: "People joins",
    resources: "HR roster, screening and training imports",
    category: "people",
    setup: { href: null, label: "Open setup guide", guideAnchor: "people-joins-setup" },
  },
  tenable_vm: {
    label: "Tenable VM",
    resources: "Assets and vulnerability findings",
    category: "security",
    setup: { href: null, label: "Open setup guide", guideAnchor: "tenable-vulnerability-management-setup" },
  },
  qualys_vmdr: {
    label: "Qualys VMDR",
    resources: "Hosts and vulnerability detections",
    category: "security",
    setup: { href: null, label: "Open setup guide", guideAnchor: "qualys-vmdr-setup" },
  },
};

/** The connector whose own screen is at this address; that screen's title carries the connector's mark. */
export function providerOfScreen(href: string): ConnectorProvider | undefined {
  return (Object.keys(providerDisplay) as ConnectorProvider[]).find((provider) => providerDisplay[provider].setup.href === href);
}
