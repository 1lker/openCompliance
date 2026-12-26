import { connectorText } from "./connectorText";
import type { Check, WorkspaceAccess } from "../api";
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
  get cloud() { return connectorText("connectors.cloudHosting"); },
  get identity() { return connectorText("connectors.identityWorkspace"); },
  get code() { return connectorText("connectors.codeDelivery"); },
  get devices() { return connectorText("connectors.devices"); },
  get people() { return connectorText("connectors.peopleHR"); },
  get security() { return connectorText("connectors.securityOps"); },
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

/** A source whose evidence arrives as files a person imports: it has no account to connect and no run of its own. */
export type FileImportSource = "prowler";

/** What the Connectors list shows of a file-import source: its name, what it reads, its category and its page. */
export const fileImportDisplay: Record<FileImportSource, {
  label: string;
  resources: string;
  category: ConnectorCategory;
  href: string;
}> = {
  prowler: {
    get label() { return connectorText("connectors.prowler"); },
    get resources() { return connectorText("connectors.awsScanReports"); },
    category: "security",
    get href() { return workspaceHref("prowler-scans"); },
  },
};

/** Task sync's row: it reads no evidence; it keeps owners and completion the same in a tracker and takes Slack commands. */
export const TASK_SYNC_ROW = "task_sync";
export const taskSyncDisplay: { label: string; resources: string; category: ConnectorCategory; href: string } = {
  get label() { return connectorText("taskSync.title"); },
  get resources() { return connectorText("taskSync.rowResources"); },
  category: "code",
  get href() { return workspaceHref("task-sync"); },
};

/** A list row's name, what it reads and its category, whichever kind of row it is. */
export function listRowDisplay(provider: ConnectorProvider | FileImportSource | typeof TASK_SYNC_ROW): {
  label: string;
  resources: string;
  category: ConnectorCategory;
} {
  if (provider === TASK_SYNC_ROW) return taskSyncDisplay;
  return provider === "prowler" ? fileImportDisplay[provider] : providerDisplay[provider];
}

function connectorSetup(view: WorkspaceView, label: string, guideAnchor: string | null): ProviderDisplay["setup"] {
  return { view, href: workspaceHref(view), label, guideAnchor };
}

/**
 * Everything a screen shows about a provider. Typed over the contract's provider list, so a provider
 * added to the API without an entry here fails the type check in this one place.
 */
export const providerDisplay: Record<ConnectorProvider, ProviderDisplay> = {
  github: {
    get label() { return connectorText("connectors.github"); },
    get resources() { return connectorText("connectors.repositories"); },
    category: "code",
    get setup() { return connectorSetup("github", connectorText("connectors.openGitHubConnection"), "github-app-setup"); },
  },
  google_workspace: {
    get label() { return connectorText("connectors.googleWorkspace"); },
    get resources() { return connectorText("connectors.customerAndUsers"); },
    category: "identity",
    get setup() { return connectorSetup("google-workspace", connectorText("connectors.openGoogleWorkspace"), "google-workspace-setup"); },
  },
  google_cloud: {
    get label() { return connectorText("connectors.googleCloud"); },
    get resources() { return connectorText("connectors.projects"); },
    category: "cloud",
    get setup() { return connectorSetup("google-cloud", connectorText("connectors.openGoogleCloud"), "google-cloud-setup"); },
  },
  slack: {
    get label() { return connectorText("connectors.slack"); },
    get resources() { return connectorText("connectors.workspace"); },
    category: "identity",
    get setup() { return connectorSetup("slack", connectorText("connectors.openSlack"), "slack-setup"); },
  },
  email_domain: {
    get label() { return connectorText("connectors.emailDomains"); },
    get resources() { return connectorText("connectors.domains"); },
    category: "security",
    get setup() { return connectorSetup("email-domains", connectorText("connectors.openEmailDomains"), "email-domain-setup"); },
  },
  websites: {
    get label() { return connectorText("connectors.websites"); },
    get resources() { return connectorText("connectors.websites"); },
    category: "security",
    get setup() { return connectorSetup("websites", connectorText("connectors.openWebsites"), "website-setup"); },
  },
  azure: {
    get label() { return connectorText("connectors.azure"); },
    get resources() { return connectorText("connectors.subscriptions"); },
    category: "cloud",
    get setup() { return connectorSetup("azure", connectorText("connectors.openAzureConnection"), "azure-setup"); },
  },
  aws: {
    get label() { return connectorText("connectors.aws"); },
    get resources() { return connectorText("connectors.accountAndRegions"); },
    category: "cloud",
    get setup() { return connectorSetup("aws", connectorText("connectors.openAWSAccount"), "aws-account-setup"); },
  },
  entra: {
    get label() { return connectorText("connectors.microsoftEntraID"); },
    get resources() { return connectorText("connectors.tenant"); },
    category: "identity",
    get setup() { return connectorSetup("entra", connectorText("connectors.openEntraConnection"), "microsoft-entra-id-setup"); },
  },
  okta: {
    get label() { return connectorText("connectors.okta"); },
    get resources() { return connectorText("connectors.org"); },
    category: "identity",
    get setup() { return connectorSetup("okta", connectorText("connectors.openOkta"), "okta-setup"); },
  },
  rippling: {
    get label() { return connectorText("connectors.rippling"); },
    get resources() { return connectorText("connectors.company"); },
    category: "people",
    get setup() { return connectorSetup("rippling", connectorText("connectors.openRippling"), "rippling-setup"); },
  },
  jumpcloud: {
    get label() { return connectorText("connectors.jumpcloud"); },
    get resources() { return connectorText("connectors.organization"); },
    category: "identity",
    get setup() { return connectorSetup("jumpcloud", connectorText("connectors.openJumpCloud"), "jumpcloud-setup"); },
  },
  supabase: {
    get label() { return connectorText("connectors.supabase"); },
    get resources() { return connectorText("connectors.organizationAndProjects"); },
    category: "cloud",
    get setup() { return connectorSetup("supabase", connectorText("connectors.openSupabase"), "supabase-setup"); },
  },
  vercel: {
    get label() { return connectorText("connectors.vercel"); },
    get resources() { return connectorText("connectors.team"); },
    category: "cloud",
    get setup() { return connectorSetup("vercel", connectorText("connectors.openVercel"), "vercel-setup"); },
  },
  cloudflare: {
    get label() { return connectorText("connectors.cloudflare"); },
    get resources() { return connectorText("connectors.accountAndZones"); },
    category: "cloud",
    get setup() { return connectorSetup("cloudflare", connectorText("connectors.openCloudflare"), "cloudflare-setup"); },
  },
  netlify: {
    get label() { return connectorText("connectors.netlify"); },
    get resources() { return connectorText("connectors.team"); },
    category: "cloud",
    get setup() { return connectorSetup("netlify", connectorText("connectors.openNetlify"), "netlify-setup"); },
  },
  render: {
    get label() { return connectorText("connectors.render"); },
    get resources() { return connectorText("connectors.workspace"); },
    category: "cloud",
    get setup() { return connectorSetup("render", connectorText("connectors.openRender"), "render-setup"); },
  },
  digitalocean: {
    get label() { return connectorText("connectors.digitalocean"); },
    get resources() { return connectorText("connectors.team"); },
    category: "cloud",
    get setup() { return connectorSetup("digitalocean", connectorText("connectors.openDigitalOcean"), "digitalocean-setup"); },
  },
  mongodb_atlas: {
    get label() { return connectorText("connectors.mongodbAtlas"); },
    get resources() { return connectorText("connectors.organization"); },
    category: "cloud",
    get setup() { return connectorSetup("mongodb-atlas", connectorText("connectors.openMongoDBAtlas"), "mongodb-atlas-setup"); },
  },
  intune: {
    get label() { return connectorText("connectors.microsoftIntune"); },
    get resources() { return connectorText("connectors.tenant"); },
    category: "devices",
    get setup() { return connectorSetup("intune", connectorText("connectors.openMicrosoftIntune"), "microsoft-intune-setup"); },
  },
  jamf_pro: {
    get label() { return connectorText("connectors.jamfPro"); },
    get resources() { return connectorText("connectors.server"); },
    category: "devices",
    get setup() { return connectorSetup("jamf-pro", connectorText("connectors.openJamfPro"), "jamf-pro-setup"); },
  },
  kandji: {
    get label() { return connectorText("connectors.kandjiIru"); },
    get resources() { return connectorText("connectors.tenant"); },
    category: "devices",
    get setup() { return connectorSetup("kandji", connectorText("connectors.openKandjiIru"), "kandji-iru-setup"); },
  },
  azure_devops: {
    get label() { return connectorText("connectors.azureDevOps"); },
    get resources() { return connectorText("connectors.organizationAndRepositories"); },
    category: "code",
    get setup() { return connectorSetup("azure-devops", connectorText("connectors.openAzureDevOps"), "azure-devops-services-setup"); },
  },
  bitbucket: {
    get label() { return connectorText("connectors.bitbucketCloud"); },
    get resources() { return connectorText("connectors.workspaceAndRepositories"); },
    category: "code",
    get setup() { return connectorSetup("bitbucket", connectorText("connectors.openBitbucketCloud"), "bitbucket-cloud-setup"); },
  },
  gitlab: {
    get label() { return connectorText("connectors.gitlab"); },
    get resources() { return connectorText("connectors.instanceAndProjects"); },
    category: "code",
    get setup() { return connectorSetup("gitlab", connectorText("connectors.openGitLab"), "gitlab-setup"); },
  },
  crowdstrike_falcon: {
    get label() { return connectorText("connectors.crowdstrikeFalcon"); },
    get resources() { return connectorText("connectors.tenant"); },
    category: "security",
    get setup() { return connectorSetup("crowdstrike-falcon", connectorText("connectors.openCrowdStrikeFalcon"), "crowdstrike-falcon-setup"); },
  },
  microsoft_defender_endpoint: {
    get label() { return connectorText("connectors.microsoftDefenderForEndpoint"); },
    get resources() { return connectorText("connectors.tenant"); },
    category: "security",
    setup: connectorSetup(
      "microsoft-defender-endpoint",
      connectorText("connectors.openMicrosoftDefenderForEndpoint"),
      "microsoft-defender-for-endpoint-setup",
    ),
  },
  datadog: {
    get label() { return connectorText("connectors.datadog"); },
    get resources() { return connectorText("connectors.site"); },
    category: "security",
    get setup() { return connectorSetup("datadog", connectorText("connectors.openDatadog"), "datadog-setup"); },
  },
  knowbe4: {
    get label() { return connectorText("connectors.knowbe4"); },
    get resources() { return connectorText("connectors.account"); },
    category: "people",
    get setup() { return connectorSetup("knowbe4", connectorText("connectors.openKnowBe4"), "knowbe4-setup"); },
  },
  onepassword: {
    get label() { return connectorText("connectors.1password"); },
    get resources() { return connectorText("connectors.account"); },
    category: "identity",
    get setup() { return connectorSetup("onepassword", connectorText("connectors.open1Password"), "1password-setup"); },
  },
  pagerduty: {
    get label() { return connectorText("connectors.pagerduty"); },
    get resources() { return connectorText("connectors.accountAndServices"); },
    category: "security",
    get setup() { return connectorSetup("pagerduty", connectorText("connectors.openPagerDuty"), "pagerduty-setup"); },
  },
  bamboohr: {
    get label() { return connectorText("connectors.bamboohr"); },
    get resources() { return connectorText("connectors.company"); },
    category: "people",
    get setup() { return connectorSetup("bamboohr", connectorText("connectors.openBambooHR"), "bamboohr-setup"); },
  },
  deel: {
    get label() { return connectorText("connectors.deel"); },
    get resources() { return connectorText("connectors.organization"); },
    category: "people",
    get setup() { return connectorSetup("deel", connectorText("connectors.openDeel"), "deel-setup"); },
  },
  jira: {
    get label() { return connectorText("connectors.jiraCloud"); },
    get resources() { return connectorText("connectors.siteAndProjects"); },
    category: "code",
    get setup() { return connectorSetup("jira", connectorText("connectors.openJiraCloud"), "jira-cloud-setup"); },
  },
  linear: {
    get label() { return connectorText("connectors.linear"); },
    get resources() { return connectorText("connectors.workspaceAndTeams"); },
    category: "code",
    get setup() { return connectorSetup("linear", connectorText("connectors.openLinear"), "linear-setup"); },
  },
  snyk: {
    get label() { return connectorText("connectors.snyk"); },
    get resources() { return connectorText("connectors.organizationsAndRepositories"); },
    category: "security",
    get setup() { return connectorSetup("snyk", connectorText("connectors.openSnyk"), "snyk-setup"); },
  },
  sophos_central: {
    get label() { return connectorText("connectors.sophosCentral"); },
    get resources() { return connectorText("connectors.endpoints"); },
    category: "security",
    get setup() { return connectorSetup("sophos-central", connectorText("connectors.openSophosCentral"), "sophos-central-setup"); },
  },
  snowflake: {
    get label() { return connectorText("connectors.snowflake"); },
    get resources() { return connectorText("connectors.accountAndUsers"); },
    category: "cloud",
    get setup() { return connectorSetup("snowflake", connectorText("connectors.openSnowflake"), "snowflake-setup"); },
  },
  tenable_vm: {
    get label() { return connectorText("connectors.tenableVM"); },
    get resources() { return connectorText("connectors.assetsAndVulnerabilityFindings"); },
    category: "security",
    get setup() { return connectorSetup("tenable-vm", connectorText("connectors.openTenableVM"), "tenable-vulnerability-management-setup"); },
  },
  qualys_vmdr: {
    get label() { return connectorText("connectors.qualysVMDR"); },
    get resources() { return connectorText("connectors.hostsAndVulnerabilityDetections"); },
    category: "security",
    get setup() { return connectorSetup("qualys-vmdr", connectorText("connectors.openQualysVMDR"), "qualys-vmdr-setup"); },
  },
  fleet: {
    get label() { return connectorText("connectors.fleet"); },
    get resources() { return connectorText("connectors.hostsAndDiskEncryption"); },
    category: "devices",
    get setup() { return connectorSetup("fleet", connectorText("connectors.openFleet"), "fleet-setup"); },
  },
  personio: {
    get label() { return connectorText("connectors.personio"); },
    get resources() { return connectorText("connectors.company"); },
    category: "people",
    get setup() { return connectorSetup("personio", connectorText("connectors.openPersonio"), "personio-setup"); },
  },
  hibob: {
    get label() { return connectorText("connectors.hibob"); },
    get resources() { return connectorText("connectors.company"); },
    category: "people",
    get setup() { return connectorSetup("hibob", connectorText("connectors.openHibob"), "hibob-setup"); },
  },
  auth0: {
    get label() { return connectorText("connectors.auth0"); },
    get resources() { return connectorText("connectors.tenant"); },
    category: "identity",
    get setup() { return connectorSetup("auth0", connectorText("connectors.openAuth0"), "auth0-setup"); },
  },
  tailscale: {
    get label() { return connectorText("connectors.tailscale"); },
    get resources() { return connectorText("connectors.tailnet"); },
    category: "devices",
    get setup() { return connectorSetup("tailscale", connectorText("connectors.openTailscale"), "tailscale-setup"); },
  },
  sentinelone: {
    get label() { return connectorText("connectors.sentinelone"); },
    get resources() { return connectorText("connectors.managementConsole"); },
    category: "security",
    get setup() { return connectorSetup("sentinelone", connectorText("connectors.openSentinelone"), "sentinelone-setup"); },
  },
  oci: {
    get label() { return connectorText("connectors.oci"); },
    get resources() { return connectorText("connectors.ociResources"); },
    category: "cloud",
    get setup() { return connectorSetup("oci", connectorText("connectors.openOci"), "oci-setup"); },
  },
  anthropic: {
    get label() { return connectorText("connectors.anthropic"); },
    get resources() { return connectorText("connectors.anthropicResources"); },
    category: "code",
    get setup() { return connectorSetup("anthropic", connectorText("connectors.openAnthropic"), "anthropic-setup"); },
  },
  openai: {
    get label() { return connectorText("connectors.openai"); },
    get resources() { return connectorText("connectors.openaiResources"); },
    category: "code",
    get setup() { return connectorSetup("openai", connectorText("connectors.openOpenai"), "openai-setup"); },
  },
  clerk: {
    get label() { return connectorText("connectors.clerk"); },
    get resources() { return connectorText("connectors.clerkResources"); },
    category: "identity",
    get setup() { return connectorSetup("clerk", connectorText("connectors.openClerk"), "clerk-setup"); },
  },
  doppler: {
    get label() { return connectorText("connectors.doppler"); },
    get resources() { return connectorText("connectors.dopplerResources"); },
    category: "identity",
    get setup() { return connectorSetup("doppler", connectorText("connectors.openDoppler"), "doppler-setup"); },
  },
  hetzner: {
    get label() { return connectorText("connectors.hetzner"); },
    get resources() { return connectorText("connectors.hetznerResources"); },
    category: "cloud",
    get setup() { return connectorSetup("hetzner", connectorText("connectors.openHetzner"), "hetzner-setup"); },
  },
  terraform: {
    get label() { return connectorText("connectors.terraform"); },
    get resources() { return connectorText("connectors.terraformResources"); },
    category: "cloud",
    get setup() { return connectorSetup("terraform", connectorText("connectors.openTerraform"), "terraform-setup"); },
  },
  kubernetes: {
    get label() { return connectorText("connectors.kubernetes"); },
    get resources() { return connectorText("connectors.kubernetesResources"); },
    category: "cloud",
    get setup() { return connectorSetup("kubernetes", connectorText("connectors.openKubernetes"), "kubernetes-setup"); },
  },
  sentry: {
    get label() { return connectorText("connectors.sentry"); },
    get resources() { return connectorText("connectors.membersAndTwoFactor"); },
    category: "code",
    get setup() { return connectorSetup("sentry", connectorText("connectors.openSentry"), "sentry-setup"); },
  },
  posthog: {
    get label() { return connectorText("connectors.posthog"); },
    get resources() { return connectorText("connectors.posthogResources"); },
    category: "code",
    get setup() { return connectorSetup("posthog", connectorText("connectors.openPosthog"), "posthog-setup"); },
  },
  notion: {
    get label() { return connectorText("connectors.notion"); },
    get resources() { return connectorText("connectors.membersAndEmailDomains"); },
    category: "identity",
    get setup() { return connectorSetup("notion", connectorText("connectors.openNotion"), "notion-setup"); },
  },
  confluence: {
    get label() { return connectorText("connectors.confluence"); },
    get resources() { return connectorText("connectors.spacesAndAnonymousAccess"); },
    category: "identity",
    get setup() { return connectorSetup("confluence", connectorText("connectors.openConfluence"), "confluence-setup"); },
  },
  zendesk: {
    get label() { return connectorText("connectors.zendesk"); },
    get resources() { return connectorText("connectors.teamMembersAndTwoFactor"); },
    category: "identity",
    get setup() { return connectorSetup("zendesk", connectorText("connectors.openZendesk"), "zendesk-setup"); },
  },
  // The lists a workspace sends itself, which only custom tests read. They are kept on Tests, not among the connectors.
  custom_lists: {
    get label() { return connectorText("connectors.customLists"); },
    get resources() { return connectorText("connectors.customLists"); },
    category: "people",
    get setup() { return { view: null, href: null, label: connectorText("connectors.customLists"), guideAnchor: null }; },
  },
  people_joins: {
    get label() { return connectorText("connectors.peopleJoins"); },
    get resources() { return connectorText("connectors.hrRosterScreeningAndTrainingImports"); },
    category: "people",
    get setup() { return connectorSetup("people-joins", connectorText("connectors.openPeopleJoins"), "people-joins-setup"); },
    get disabledTestReason() { return connectorText("connectors.needsHRRosterAndImports"); },
    get connectControlPrompt() { return connectorText("connectors.connectAnHRSystemAndImportRecords"); },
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

/**
 * Whether a member's decision put the check's repository out of scope. Any other source is simply no longer read, and
 * so is a repository of an account the connector no longer reads.
 */
export function isScopeDecision(check: Check): boolean {
  return Boolean(check.outOfScope?.decidedBy);
}
