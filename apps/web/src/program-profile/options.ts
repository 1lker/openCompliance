import type { components } from "../generated/schema";
import type { WorkspaceView } from "../workspace-session/types";

type Schemas = components["schemas"];
type Answers = Schemas["ProgramAnswers"];

/** The steps that save the profile, in the order the page shows them. A fourth step lists what to do next. */
export const PROFILE_STEPS = ["company", "frameworks", "systems"] as const satisfies readonly Schemas["ProfileStep"][];

export const HEADCOUNT_LABELS: Record<Schemas["Headcount"], string> = {
  up_to_10: "1–10",
  up_to_50: "11–50",
  up_to_200: "51–200",
  up_to_1000: "201–1,000",
  over_1000: "More than 1,000",
};

export const WORK_MODEL_LABELS: Record<Schemas["WorkModel"], string> = {
  remote: "Fully remote",
  hybrid: "Office and remote",
  office: "In an office",
};

export const MARKET_LABELS: Record<Schemas["Market"], string> = {
  eu: "European Union",
  uk: "United Kingdom",
  us: "United States",
  tr: "Türkiye",
  other: "Elsewhere",
};

export const DATA_KIND_LABELS: Record<Schemas["DataKind"], string> = {
  personal: "Personal data of customers or their users",
  card_payments: "Payment card data",
  health: "Health information",
};

export const IDENTITY_PROVIDER_LABELS: Record<Schemas["IdentityProvider"], string> = {
  google_workspace: "Google Workspace",
  entra: "Microsoft Entra ID",
  okta: "Okta",
  jumpcloud: "JumpCloud",
  other: "Something else",
};

export const CLOUD_PROVIDER_LABELS: Record<Schemas["CloudProvider"], string> = {
  aws: "AWS",
  azure: "Microsoft Azure",
  google_cloud: "Google Cloud",
  digitalocean: "DigitalOcean",
  heroku: "Heroku",
  render: "Render",
  vercel: "Vercel",
  netlify: "Netlify",
  cloudflare: "Cloudflare",
  supabase: "Supabase",
  mongodb_atlas: "MongoDB Atlas",
  other: "Something else",
};

export const CODE_HOST_LABELS: Record<Schemas["CodeHost"], string> = {
  github: "GitHub",
  gitlab: "GitLab",
  bitbucket: "Bitbucket",
  azure_devops: "Azure DevOps",
  other: "Something else",
};

export const HR_SYSTEM_LABELS: Record<Schemas["HrSystem"], string> = {
  rippling: "Rippling",
  bamboohr: "BambooHR",
  deel: "Deel",
  other: "Something else",
};

export const DEVICE_MANAGEMENT_LABELS: Record<Schemas["DeviceManagement"], string> = {
  jamf_pro: "Jamf Pro",
  kandji: "Kandji (Iru)",
  intune: "Microsoft Intune",
  fleet: "Fleet",
  jumpcloud: "JumpCloud",
  other: "Something else",
};

/** Every list answer with the labels of the values it may hold. */
export const ANSWER_LISTS = {
  markets: MARKET_LABELS,
  dataKinds: DATA_KIND_LABELS,
  identityProviders: IDENTITY_PROVIDER_LABELS,
  cloudProviders: CLOUD_PROVIDER_LABELS,
  codeHosts: CODE_HOST_LABELS,
  hrSystems: HR_SYSTEM_LABELS,
  deviceManagement: DEVICE_MANAGEMENT_LABELS,
} as const satisfies Partial<Record<keyof Answers, Record<string, string>>>;

/** A framework the answers point to, with the reason in the person's own terms. */
export type FrameworkSuggestion = { framework: string; reason: string };

const LARGER = new Set<Answers["headcount"]>(["up_to_200", "up_to_1000", "over_1000"]);

/**
 * The frameworks the company answers point to, most widely asked for first. Only shipped frameworks whose scope the
 * answers settle are suggested; the rest stay one click away on the same list.
 */
export function suggestedFrameworks(answers: Answers): FrameworkSuggestion[] {
  const markets = new Set(answers.markets);
  const data = new Set(answers.dataKinds);
  const suggestions: FrameworkSuggestion[] = [];
  if (markets.has("us")) {
    suggestions.push({ framework: "aicpa-soc2-security", reason: "US customers usually ask for a SOC 2 report." });
  }
  if (markets.has("eu") || markets.has("uk") || markets.has("tr") || markets.has("other") || markets.size === 0) {
    suggestions.push({ framework: "iso-iec-27001", reason: "Customers outside the US usually ask for ISO/IEC 27001." });
  }
  if (data.has("personal")) {
    if (markets.has("eu")) suggestions.push({ framework: "eu-gdpr", reason: "You hold personal data of people in the EU." });
    if (markets.has("uk")) suggestions.push({ framework: "uk-gdpr", reason: "You hold personal data of people in the UK." });
    if (markets.has("tr")) suggestions.push({ framework: "tr-kvkk", reason: "You hold personal data of people in Türkiye." });
  }
  if (data.has("card_payments")) {
    suggestions.push({ framework: "pci-dss", reason: "You store, process or transmit payment card data." });
  }
  if (data.has("health") && markets.has("us")) {
    suggestions.push({ framework: "hipaa-security-rule", reason: "You handle health information in the US." });
  }
  if (markets.has("uk")) {
    suggestions.push({ framework: "uk-cyber-essentials", reason: "UK public sector buyers ask for Cyber Essentials." });
  }
  if (markets.has("eu") && LARGER.has(answers.headcount)) {
    suggestions.push({ framework: "eu-nis2", reason: "Companies of 50 people or more in covered EU sectors fall under NIS2." });
  }
  return suggestions;
}

/** A connector the systems answers point to: its name and the screen where it is turned on. */
export type ConnectorSuggestion = { key: string; name: string; view: WorkspaceView };

const CONNECTOR_VIEWS: Record<string, WorkspaceView> = {
  google_workspace: "google-workspace",
  entra: "entra",
  okta: "okta",
  jumpcloud: "jumpcloud",
  aws: "aws",
  azure: "azure",
  google_cloud: "google-cloud",
  digitalocean: "digitalocean",
  heroku: "heroku",
  render: "render",
  vercel: "vercel",
  netlify: "netlify",
  cloudflare: "cloudflare",
  supabase: "supabase",
  mongodb_atlas: "mongodb-atlas",
  github: "github",
  gitlab: "gitlab",
  bitbucket: "bitbucket",
  azure_devops: "azure-devops",
  rippling: "rippling",
  bamboohr: "bamboohr",
  deel: "deel",
  jamf_pro: "jamf-pro",
  kandji: "kandji",
  intune: "intune",
  // Fleet has no screen of its own; it is turned on from Connectors.
  fleet: "connectors",
};

/** The connectors that match the systems named, each once, in the order the questions ask. */
export function suggestedConnectors(answers: Answers): ConnectorSuggestion[] {
  const seen = new Set<string>();
  const out: ConnectorSuggestion[] = [];
  const lists: [readonly string[], Record<string, string>][] = [
    [answers.identityProviders, IDENTITY_PROVIDER_LABELS],
    [answers.cloudProviders, CLOUD_PROVIDER_LABELS],
    [answers.codeHosts, CODE_HOST_LABELS],
    [answers.hrSystems, HR_SYSTEM_LABELS],
    [answers.deviceManagement, DEVICE_MANAGEMENT_LABELS],
  ];
  for (const [values, labels] of lists) {
    for (const value of values) {
      const view = CONNECTOR_VIEWS[value];
      if (!view || seen.has(value)) continue;
      seen.add(value);
      out.push({ key: value, name: labels[value] ?? value, view });
    }
  }
  return out;
}
