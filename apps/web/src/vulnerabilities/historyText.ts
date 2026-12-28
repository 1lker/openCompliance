import { dateLabel, formatInlineCount, translate } from "../i18n/securityOperations";
import { closedTimelinessLabels, formatIsoDatesInText, severityLabels, statusLabels } from "./labels";

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** A day as the server writes it into a history sentence, such as "17 Dec 2026". */
const DAY = String.raw`(\d{1,2} [A-Z][a-z]{2} \d{4})`;

function day(value: string): string {
  const [date = "", month = "", year = ""] = value.split(" ");
  return dateLabel(`${year}-${String(MONTHS.indexOf(month) + 1).padStart(2, "0")}-${date.padStart(2, "0")}`);
}

function count(value: string): string {
  return formatInlineCount(Number(value));
}

/** The label of a stored code, or the code itself when this version of the app does not know it. */
function label(labels: Record<string, string>, code: string): string {
  return Object.hasOwn(labels, code) ? labels[code]! : code;
}

/** What a scanner's own ignore mark means here, with the mark's ID where the scanner gave one. */
function ignored(key: "ignoredStillOpen" | "ignoredDecisionStays" | "unignored", scanner: string, id: string | undefined): string {
  const sentence = translate(`vulnerabilities.historyText.${key}`, { scanner });
  return id ? `${sentence} ${translate("vulnerabilities.historyText.ignoreId", { id })}` : sentence;
}

/** A group the sentence left out arrives as undefined. */
type Sentence = [pattern: RegExp, text: (...parts: (string | undefined)[]) => string];

// The database keeps each entry as the English sentence the server wrote that day, so the entry is read back here to be
// told in the reader's language. The names and reasons people wrote stay as they are.
const SENTENCES: Sentence[] = [
  [new RegExp(`^Recorded (\\w+) vulnerability; due date ${DAY} \\((\\d+) days from found date ${DAY}\\)\\.$`),
    (severity, due, days, found) => translate("vulnerabilities.historyText.recorded", {
      severity: label(severityLabels, severity!), due: day(due!), found: day(found!), count: Number(days), number: count(days!),
    })],
  [new RegExp(`^Imported from '(.*)' \\(row (\\d+), batch #(\\d+)\\); due date ${DAY} \\((\\d+) days\\)\\.$`, "s"),
    (file, row, batch, due, days) => translate("vulnerabilities.historyText.imported", {
      file, row: count(row!), batch, due: day(due!), count: Number(days), number: count(days!),
    })],
  [new RegExp(`^Imported from '(.*)' \\(batch #(\\d+)\\); due date ${DAY} \\((\\d+) days\\)\\.$`, "s"),
    (scanner, batch, due, days) => translate("vulnerabilities.historyText.scanImported", {
      scanner, batch, due: day(due!), count: Number(days), number: count(days!),
    })],
  [/^Updated metadata from '(.*)' (?:import batch #(\d+) \(due date unchanged\)|scan \(batch #(\d+)\); due date unchanged)\.$/s,
    (file, imported, scanned) => translate("vulnerabilities.historyText.importUpdated", { file, batch: imported ?? scanned })],
  [/^'(.*)' now rates this (.*); the recorded severity stays (\w+)\.$/s,
    (scanner, rated, recorded) => translate("vulnerabilities.historyText.ratedDifferently", {
      scanner, rated: label(severityLabels, rated!), recorded: label(severityLabels, recorded!),
    })],
  [/^Updated details \(status: (\w+)\)\.$/,
    (status) => translate("vulnerabilities.historyText.status", { status: label(statusLabels, status!) })],
  [/^Changed owner\.$/, () => translate("vulnerabilities.historyText.owner")],
  [new RegExp(`^Marked fixed \\(late; due date was ${DAY}\\)\\.$`),
    (due) => translate("vulnerabilities.historyText.fixedLate", { due: day(due!) })],
  [new RegExp(`^Marked fixed on time \\(due date ${DAY}\\)\\.$`),
    (due) => translate("vulnerabilities.historyText.fixedOnTime", { due: day(due!) })],
  [/^Reopened: (.*)$/s, (reason) => translate("vulnerabilities.historyText.reason", { reason })],
  [/^Reopened because a (.*) scan found it again after it was marked fixed \(batch #(\d+)\); due date unchanged\.$/s,
    (scanner, batch) => translate("vulnerabilities.historyText.foundAgain", { scanner, batch })],
  [new RegExp(`^Proposed acceptance through ${DAY}\\.$`),
    (date) => translate("vulnerabilities.historyText.proposedThrough", { date: day(date!) })],
  [new RegExp(`^Approved acceptance through ${DAY}\\.$`),
    (date) => translate("vulnerabilities.historyText.acceptedThrough", { date: day(date!) })],
  [/^Rejected acceptance proposal\.$/, () => translate("vulnerabilities.historyText.proposalRejected")],
  [new RegExp(`^Acceptance expired after ${DAY}; vulnerability returned to open\\.$`),
    (date) => translate("vulnerabilities.historyText.acceptanceExpired", { date: day(date!) })],
  [/^Proposed marking vulnerability as false positive \(awaiting second person confirmation\)\.$/,
    () => translate("vulnerabilities.historyText.waitsForSecond")],
  [/^Confirmed false positive by second operator\.$/, () => translate("vulnerabilities.historyText.confirmedBySecond")],
  [/^Rejected false-positive proposal\.$/, () => translate("vulnerabilities.historyText.proposalRejected")],
  [/^(?:Selected for reviewer access under|Removed reviewer selection for) engagement '(.*)'\.$/s,
    (title) => translate("vulnerabilities.historyText.engagement", { title })],
  [/^Removed reviewer selection for audit engagement\.$/, () => translate("vulnerabilities.historyText.unnamedEngagement")],
  [/^Closed as fixed \((on_time|late)\) because complete (?:scan '(.*)'|(.*) scan) \(batch #(\d+)\) no longer reported it\.$/s,
    (timeliness, imported, scanned, batch) => translate("vulnerabilities.historyText.closedByScan", {
      timeliness: label(closedTimelinessLabels, timeliness!), scanner: imported ?? scanned, batch,
    })],
  [/^Not reported (?:in complete scan '(.*)'|as open in complete (.*) scan) \((?:import|batch) #(\d+)\)\.$/s,
    (imported, scanned, batch) => translate("vulnerabilities.historyText.notReported", { scanner: imported ?? scanned, batch })],
  [/^Marked ignored in (.*?)(?: \(ignore ID (.*)\))?; remains open in Open Compliance until accepted or marked false positive\.$/s,
    (scanner, id) => ignored("ignoredStillOpen", scanner!, id)],
  [/^Marked ignored in (.*?)(?: \(ignore ID (.*)\))?; existing Open Compliance disposition preserved\.$/s,
    (scanner, id) => ignored("ignoredDecisionStays", scanner!, id)],
  [/^Un-ignored in (.*?)(?: \(previous ignore ID (.*)\))?\.$/s, (scanner, id) => ignored("unignored", scanner!, id)],
  [/^(.*) no longer lists this\.$/s, (scanner) => translate("vulnerabilities.historyText.unlisted", { scanner })],
  [/^(.*) lists this again\.$/s, (scanner) => translate("vulnerabilities.historyText.listedAgain", { scanner })],
];

/** A history entry in the reader's language; one this version does not recognise is shown as it was recorded. */
export function historyText(summary: string): string {
  for (const [pattern, text] of SENTENCES) {
    const match = pattern.exec(summary);
    if (match) return text(...match.slice(1));
  }
  return formatIsoDatesInText(summary);
}
