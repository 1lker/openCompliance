import { i18n } from "../i18n";
import { connectorCount, connectorText } from "./connectorText";

/** A sentence the server writes in English, and how the reader's language says it. */
type ServerSentence = readonly [RegExp, (parts: string[]) => string];

function say(text: string, sentences: readonly ServerSentence[]): string {
  if (i18n.language === "en") return text;
  for (const [sentence, translated] of sentences) {
    const match = sentence.exec(text);
    if (match) return translated(match.slice(1));
  }
  return text;
}

const count = (digits = "") => ({ count: Number(digits), total: connectorCount(Number(digits)) });

const SLACK_SUMMARIES: readonly ServerSentence[] = [
  [/^Two-factor authentication for (\d+) active owners and admins in Slack (.+)\.$/, ([total, team]) =>
    connectorText("serverText.slackAdminsTwoFactor", { ...count(total), team })],
  [/^Two-factor authentication for (\d+) active members in Slack (.+)\.$/, ([total, team]) =>
    connectorText("serverText.slackMembersTwoFactor", { ...count(total), team })],
  [/^(\d+) active owners and admins in Slack (.+) \(no limit set\)\.$/, ([total, team]) =>
    connectorText("serverText.slackAdminsNoLimit", { ...count(total), team })],
  [/^(\d+) active owners and admins in Slack (.+) \(limit (\d+)\)\.$/, ([total, team, limit]) =>
    connectorText("serverText.slackAdminsLimit", { ...count(total), team, limit: connectorCount(Number(limit)) })],
  [/^The member list of Slack (.+) could not be read, so nobody was counted\.$/, ([team]) =>
    connectorText("serverText.slackMembersUnread", { team })],
  [/^Slack accounts of the (\d+) people who left, from the (.+) roster, in Slack (.+)\.$/, ([total, source, team]) =>
    connectorText("serverText.slackLeavers", { ...count(total), source, team })],
  [/^The Slack accounts of the people who left could not be judged in Slack (.+): (\S+) is required to match members by email\.$/,
    ([team, scope]) => connectorText("serverText.slackLeaversScope", { team, scope })],
  [/^The Slack accounts of the people who left could not be judged in Slack (.+): no people roster was read in full\.$/, ([team]) =>
    connectorText("serverText.slackLeaversNoRoster", { team })],
  [/^The Slack accounts of the people who left could not be judged in Slack (.+): \S+ HR sources have people rosters for this workspace \((.+)\)\. .+$/,
    ([team, sources]) => connectorText("serverText.slackLeaversManyRosters", { team, sources })],
  [/^The Slack accounts of the people who left could not be judged in Slack ([^:]+)\.$/, ([team]) =>
    connectorText("serverText.slackLeaversNotJudged", { team })],
];

/** What a Slack test's latest run covered, in the reader's language. */
export const slackSummaryText = (summary: string) => say(summary, SLACK_SUMMARIES);

/** A setting as a refusal names it: its label in quotes, or its server name where the label is not known. */
const SETTING = '("[^"]+"|[A-Z][A-Z0-9_]+)';

const REFUSALS: readonly ServerSentence[] = [
  [/^the (.+) connector is unavailable in (?:public demo|approval example) mode$/, ([name]) =>
    connectorText("serverText.refusedInDemo", { name })],
  [/^configure shared OIDC sign-in before enabling (?:the )?(.+?)(?: connector| capture)?$/, ([name]) =>
    connectorText("serverText.refusedWithoutSignIn", { name })],
  [new RegExp(`^${SETTING} and ${SETTING} are both set; set only one$`), ([first, second]) =>
    connectorText("serverText.refusedBothSet", { first, second })],
  [new RegExp(`^${SETTING} and ${SETTING}/${SETTING} are both set; .+$`), ([first, id, secret]) =>
    connectorText("serverText.refusedBothSet", { first, second: `${id} + ${secret}` })],
  [new RegExp(`^set exactly one of ${SETTING} and ${SETTING}$`), ([first, second]) =>
    connectorText("serverText.refusedOneOf", { first, second })],
  [new RegExp(`^${SETTING} or ${SETTING} must be set, and not both$`), ([first, second]) =>
    connectorText("serverText.refusedOneOf", { first, second })],
  [new RegExp(`^${SETTING} or ${SETTING} must name .+$`), ([first, second]) =>
    connectorText("serverText.refusedEitherFile", { first, second })],
  [new RegExp(`^${SETTING} must name the (?:private )?workspace that owns the .+$`), ([setting]) =>
    connectorText("serverText.refusedWorkspace", { setting })],
  [new RegExp(`^${SETTING} must name a private workspace$`), ([setting]) => connectorText("serverText.refusedWorkspace", { setting })],
  [new RegExp(`^${SETTING} must name (?:a regular file within the (?:secret |credential )?size limit|a readable, non-empty file)$`), ([setting]) =>
    connectorText("serverText.refusedFileUnfit", { setting })],
  [new RegExp(`^${SETTING} must name (?:.+ file on the server|the regular file holding .+)$`), ([setting]) =>
    connectorText("serverText.refusedFile", { setting })],
  [new RegExp(`^${SETTING} (?:could not be read(?: or is (?:not a valid regular file|empty|invalid))?|names a file that does not exist)$`), ([setting]) =>
    connectorText("serverText.refusedUnread", { setting })],
  [new RegExp(`^${SETTING} does not (?:hold|contain) a .+$`), ([setting]) => connectorText("serverText.refusedCredential", { setting })],
  [new RegExp(`^${SETTING} (?:is (?:missing or (?:invalid|has the wrong shape)|required(?: (?:when|to|for|with) .+)?))$`), ([setting]) => connectorText("serverText.refusedMissing", { setting })],
  [new RegExp(`^${SETTING} is another GitHub than .+$`), ([setting]) => connectorText("serverText.refusedOtherGithub", { setting })],
  [new RegExp(`^${SETTING} is a second GitHub Enterprise; .+$`), ([setting]) => connectorText("serverText.refusedSecondGithubEnterprise", { setting })],
  // What the value must look like names the provider's own terms and examples, so it stays in the server's words.
  [new RegExp(`^${SETTING} ((?:must|is|cannot) .+)$`), ([setting, detail]) =>
    connectorText("serverText.refusedValue", { setting, detail })],
];

/** Why the server refused a connector's saved settings, in the reader's language. */
export const refusalReasonText = (reason: string) => say(reason, REFUSALS);
