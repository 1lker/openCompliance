import { i18n, type Language } from "../i18n";
import { ANSWER_LISTS } from "../program-profile/options";
import type { ProgramAnswers } from "../program-profile/transport";
import { renderTemplateText } from "./templatePlaceholders";
import { templateIn, type PolicyTemplate } from "./templatesTransport";
import { normalizePolicyDraft, type PolicyDraft, type TemplateStart } from "./transport";

/** The words the profile's facts are written with: the language of the policy text, not of the editor's interface. */
function draftWords(language: Language) {
  const people = i18n.getFixedT(language, "people");
  return {
    label: i18n.getFixedT(language, "policies-risks-checks", "policies.profileFill"),
    headcounts: {
      up_to_10: people("options.upTo10"), up_to_50: people("options.upTo50"), up_to_200: people("options.upTo200"),
      up_to_1000: people("options.upTo1000"), over_1000: people("options.moreThan1000"),
    },
    models: { remote: people("options.fullyRemote"), hybrid: people("options.officeAndRemote"), office: people("options.inAnOffice") },
    markets: {
      eu: people("options.europeanUnion"), uk: people("options.unitedKingdom"), us: people("options.unitedStates"), tr: people("options.turkey"),
    },
    dataKinds: {
      personal: people("options.personalDataOfCustomersOrTheirUsers"), card_payments: people("options.paymentCardData"),
      health: people("options.healthInformation"),
    },
  };
}

/** The placeholder every template has for the workspace's name. */
const ORGANIZATION = "[Organization Name]";

function names(keys: readonly string[], labels: Record<string, string>) {
  return keys.filter((key) => key !== "other" && Object.hasOwn(labels, key)).map((key) => labels[key]).join(", ");
}

/**
 * What the company profile fills in `template`, whose texts are in `language`. `shipped` is the same template in
 * English, which names the placeholders the profile knows.
 */
export function profileFill({ template, shipped, language, answers, workspaceName }: {
  template: PolicyTemplate; shipped: PolicyTemplate; language: Language; answers?: ProgramAnswers; workspaceName?: string;
}) {
  if (!answers || !Object.values(answers).some((answer) => Array.isArray(answer) ? answer.length : answer)) return;

  const { label, headcounts, models, markets, dataKinds } = draftWords(language);
  const tokenIn = (english: string) => template.placeholders[shipped.placeholders.indexOf(english)];
  const values: Record<string, string> = {};
  const context: string[] = [];
  const fields: { key: keyof ProgramAnswers | "company"; value: string; placeholder?: string }[] = [];
  function add(key: typeof fields[number]["key"], value: string, token?: string) {
    const placeholder = token && tokenIn(token);
    fields.push({ key, value, placeholder });
    if (!value) return;
    if (placeholder) values[placeholder] = value;
    else context.push(`- ${label(key)}: ${value}`);
  }

  add("company", workspaceName?.trim() ?? "", ORGANIZATION);
  add("headcount", answers.headcount ? headcounts[answers.headcount] : "");
  add("workModel", answers.workModel ? models[answers.workModel] : "");
  add("markets", names(answers.markets, markets));
  add("dataKinds", names(answers.dataKinds, dataKinds));
  add("identityProviders", names(answers.identityProviders, ANSWER_LISTS.identityProviders), "[Identity Provider Name]");
  add("cloudProviders", names(answers.cloudProviders, ANSWER_LISTS.cloudProviders), "[Primary Cloud Providers - set by the operator]");
  add("codeHosts", names(answers.codeHosts, ANSWER_LISTS.codeHosts));
  add("hrSystems", names(answers.hrSystems, ANSWER_LISTS.hrSystems));
  add("deviceManagement", names(answers.deviceManagement, ANSWER_LISTS.deviceManagement), "[MDM / Endpoint Management Platform]");

  // Every template names the organization in its first block. Add only known facts, never new required placeholders.
  const lines = template.content.split("\n");
  const organization = lines.findIndex((line) => line.startsWith("- ") && line.endsWith(`: ${tokenIn(ORGANIZATION)}`));
  if (organization >= 0) lines.splice(organization + 1, 0, ...context);
  return { values, fields, content: lines.join("\n"), label };
}

/**
 * The draft a template starts without anyone editing it: its text in `language` where it is translated, with the
 * company's name and profile filled in. Placeholders the profile does not know stay in the text, and the server
 * refuses to submit the draft until a person has filled them.
 */
export function startingDraft({ shipped, language, answers, workspaceName }: {
  shipped: PolicyTemplate; language: Language; answers?: ProgramAnswers; workspaceName: string;
}): { draft: PolicyDraft; template: TemplateStart } | undefined {
  const { template, language: written } = templateIn(shipped, language);
  const fill = profileFill({ template, shipped, language: written, answers, workspaceName });
  const organization = template.placeholders[shipped.placeholders.indexOf(ORGANIZATION)];
  const values = { ...(organization ? { [organization]: workspaceName } : {}), ...fill?.values };
  const render = (text: string) => renderTemplateText(text, template.placeholders, values).text;
  const draft = normalizePolicyDraft(render(template.title), render(fill?.content ?? template.content));
  return draft && { draft, template: { id: shipped.id, version: shipped.version, language: written } };
}

// Restore profile facts locally before review. The provider never receives the profile answers.
export function retainProfileFields(text: string, fill: ReturnType<typeof profileFill>, values: Record<string, string>) {
  if (!fill) return text;
  const missing = [];
  for (const { key, value, placeholder } of fill.fields) {
    const current = placeholder ? values[placeholder] : value;
    if (!current || text.includes(current) || (placeholder && text.includes(placeholder))) continue;
    missing.push(`- ${fill.label(key)}: ${placeholder ?? current}`);
  }
  return missing.length ? [text, "", ...missing].join("\n") : text;
}
