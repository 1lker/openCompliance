import { englishMessage, i18n } from "../i18n";
import { ANSWER_LISTS } from "../program-profile/options";
import type { ProgramAnswers } from "../program-profile/transport";
import type { PolicyTemplate } from "./templatesTransport";

// The shipped policy text is English, independent of the editor's interface language.
const draftText = i18n.getFixedT("en", "policies-risks-checks");
const answer = (key: string) => englishMessage("people", `options.${key}`) ?? key;
const headcounts = {
  up_to_10: answer("upTo10"), up_to_50: answer("upTo50"), up_to_200: answer("upTo200"),
  up_to_1000: answer("upTo1000"), over_1000: answer("moreThan1000"),
};
const models = { remote: answer("fullyRemote"), hybrid: answer("officeAndRemote"), office: answer("inAnOffice") };
const markets = { eu: answer("europeanUnion"), uk: answer("unitedKingdom"), us: answer("unitedStates"), tr: answer("turkey") };
const dataKinds = {
  personal: answer("personalDataOfCustomersOrTheirUsers"), card_payments: answer("paymentCardData"), health: answer("healthInformation"),
};

function names(keys: readonly string[], labels: Record<string, string>) {
  return keys.filter((key) => key !== "other" && Object.hasOwn(labels, key)).map((key) => labels[key]).join(", ");
}

export function profileFill(template: PolicyTemplate, answers?: ProgramAnswers, workspaceName?: string) {
  if (!answers || !Object.values(answers).some((answer) => Array.isArray(answer) ? answer.length : answer)) return;

  const values: Record<string, string> = {};
  const context: string[] = [];
  const fields: { key: keyof ProgramAnswers | "company"; value: string; placeholder?: string }[] = [];
  function add(key: typeof fields[number]["key"], value: string, token?: string) {
    const placeholder = token && template.placeholders.includes(token) ? token : undefined;
    fields.push({ key, value, placeholder });
    if (!value) return;
    if (placeholder) values[placeholder] = value;
    else context.push(`- ${draftText(`policies.profileFill.${key}`)}: ${value}`);
  }

  add("company", workspaceName?.trim() ?? "", "[Organization Name]");
  add("headcount", answers.headcount ? headcounts[answers.headcount] : "");
  add("workModel", answers.workModel ? models[answers.workModel] : "");
  add("markets", names(answers.markets, markets));
  add("dataKinds", names(answers.dataKinds, dataKinds));
  add("identityProviders", names(answers.identityProviders, ANSWER_LISTS.identityProviders), "[Identity Provider Name]");
  add("cloudProviders", names(answers.cloudProviders, ANSWER_LISTS.cloudProviders), "[Primary Cloud Providers - set by the operator]");
  add("codeHosts", names(answers.codeHosts, ANSWER_LISTS.codeHosts));
  add("hrSystems", names(answers.hrSystems, ANSWER_LISTS.hrSystems));
  add("deviceManagement", names(answers.deviceManagement, ANSWER_LISTS.deviceManagement), "[MDM / Endpoint Management Platform]");

  // All starters have this document-control line. Add only known facts, never new required placeholders.
  const organization = "- Organization: [Organization Name]";
  const content = template.content.replace(organization, () => [organization, ...context].join("\n"));
  return { values, fields, content };
}

// Restore profile facts locally before review. The provider never receives the profile answers.
export function retainProfileFields(text: string, fill: ReturnType<typeof profileFill>, values: Record<string, string>) {
  if (!fill) return text;
  const missing = [];
  for (const { key, value, placeholder } of fill.fields) {
    const current = placeholder ? values[placeholder] : value;
    if (!current || text.includes(current) || (placeholder && text.includes(placeholder))) continue;
    missing.push(`- ${draftText(`policies.profileFill.${key}`)}: ${placeholder ?? current}`);
  }
  return missing.length ? [text, "", ...missing].join("\n") : text;
}
