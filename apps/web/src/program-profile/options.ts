import type { components } from "../generated/schema";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";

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

/** A provider's name as the Connectors page says it, or "Something else". */
function providerLabels<K extends string>(keys: readonly K[]): Record<K, string> {
  return Object.fromEntries(keys.map((key) => [
    key, key === "other" ? "Something else" : providerDisplay[key as ConnectorProvider].label,
  ])) as Record<K, string>;
}

export const IDENTITY_PROVIDER_LABELS = providerLabels<Schemas["IdentityProvider"]>(
  ["google_workspace", "entra", "okta", "jumpcloud", "other"],
);

export const CLOUD_PROVIDER_LABELS = providerLabels<Schemas["CloudProvider"]>([
  "aws", "azure", "google_cloud", "digitalocean", "heroku", "render", "vercel", "netlify", "cloudflare", "supabase",
  "mongodb_atlas", "other",
]);

export const CODE_HOST_LABELS = providerLabels<Schemas["CodeHost"]>(["github", "gitlab", "bitbucket", "azure_devops", "other"]);

export const HR_SYSTEM_LABELS = providerLabels<Schemas["HrSystem"]>(["rippling", "bamboohr", "deel", "other"]);

export const DEVICE_MANAGEMENT_LABELS = providerLabels<Schemas["DeviceManagement"]>(
  ["jamf_pro", "kandji", "intune", "fleet", "jumpcloud", "other"],
);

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
    suggestions.push({ framework: "eu-nis2", reason: "Companies of more than 50 people in covered EU sectors fall under NIS2." });
  }
  return suggestions;
}

/** The connectors that match the systems named, each once, in the order the questions ask. */
export function suggestedConnectors(answers: Answers): ConnectorProvider[] {
  const named = [
    ...answers.identityProviders, ...answers.cloudProviders, ...answers.codeHosts, ...answers.hrSystems,
    ...answers.deviceManagement,
  ];
  return [...new Set(named)].filter((key): key is ConnectorProvider & typeof key => Object.hasOwn(providerDisplay, key));
}
