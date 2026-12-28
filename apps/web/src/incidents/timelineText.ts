import { i18n } from "../i18n";
import { formatCount, formatDateTime, translate } from "../i18n/incidents-actions-registers";
import { INCIDENT_SEVERITY_LABELS, INCIDENT_STATE_LABELS, NOTIFICATION_DECISION_LABELS } from "./constants";
import { reportFromWork } from "./reporting/words";
import type { IncidentSeverity, IncidentState, NotificationDecision } from "./types";

/** The state, severity and decision words the server writes into a timeline entry. */
const stateText = (word = "") => INCIDENT_STATE_LABELS[word.toLowerCase() as IncidentState];
const severityText = (word = "") => word === "Low" ? translate("low") : INCIDENT_SEVERITY_LABELS[word.toLowerCase() as IncidentSeverity];
const decisionText = (words = "") => NOTIFICATION_DECISION_LABELS[words.replace(" ", "_") as NotificationDecision];

const STATE = "Open|Investigating|Contained|Resolved|Closed";
const SEVERITY = "Critical|High|Medium|Low";
const DECISION = "pending|notify|not required";
const RESULT = "(?:no target|target (\\d+) min), (?:measured (\\d+) min|(not measured, reason recorded)|not measured yet)\\.";

const LAW = "NIS2|DORA";
const REPORT = `(?:${LAW}) [a-z ]+?`;
const MOMENT = "(\\d{1,2} \\w{3} \\d{4}, \\d\\d:\\d\\d UTC)";
/** A moment the server wrote as "22 Dec 2026, 09:00 UTC". */
const momentText = (words = "") => formatDateTime(new Date(words.replace(",", "")).toISOString());

/** The decision on a law's reporting, with the moments its deadlines count from. */
function reportingDecisionText([law, not, aware, classified, handled]: (string | undefined)[]) {
  return [
    translate(not ? "timelineText.reportingMarkedNot" : "timelineText.reportingMarked", { law }),
    ...([["reporting.becameAware", aware], ["reporting.classified", classified], ["reporting.handled", handled]] as const)
      .flatMap(([label, at]) => (at ? [`${translate(label)}: ${momentText(at)}.`] : [])),
  ].join(" ");
}

/** That a report was sent to the authority, and whether it was late. */
function reportSentText([report = "", sentAt, updatedAt, late]: (string | undefined)[]) {
  return [
    translate("timelineText.reportSent", { report: reportFromWork(report), date: momentText(sentAt) }),
    ...(updatedAt ? [translate("timelineText.latestUpdateSent", { date: momentText(updatedAt) })] : []),
    ...(late ? [translate("timelineText.afterDeadline")] : []),
  ].join(" ");
}

function resultText(target: string | undefined, measured: string | undefined, reason: string | undefined) {
  return translate("timelineText.result", {
    target: target === undefined ? translate("timelineText.noTarget") : translate("timelineText.target", { minutes: formatCount(Number(target)) }),
    result: measured !== undefined ? translate("timelineText.measured", { minutes: formatCount(Number(measured)) })
      : translate(reason === undefined ? "timelineText.notMeasuredYet" : "timelineText.notMeasured"),
  });
}

/** Every sentence the server writes on the timeline itself, and how the reader's language says it. */
const SENTENCES: readonly [RegExp, (parts: string[]) => string][] = [
  [/^Incident (\S+) recorded$/, ([reference]) => translate("timelineText.incidentRecorded", { reference })],
  [/^Exercise (\S+) recorded$/, ([reference]) => translate("timelineText.exerciseRecorded", { reference })],
  [new RegExp(`^Status changed from (${STATE}) to (${STATE})$`), ([from, to]) =>
    translate("timelineText.statusChanged", { from: stateText(from), to: stateText(to) })],
  [new RegExp(`^Incident moved to (${STATE})\\.$`), ([to]) => translate("timelineText.movedTo", { to: stateText(to) })],
  [new RegExp(`^Severity changed from (${SEVERITY}) to (${SEVERITY})$`), ([from, to]) =>
    translate("timelineText.severityChanged", { from: severityText(from), to: severityText(to) })],
  [new RegExp(`^Incident severity set to (${SEVERITY})\\.$`), ([to]) => translate("timelineText.severitySet", { to: severityText(to) })],
  [/^Personal data breach assessment updated$/, () => translate("timelineText.breachUpdated")],
  [new RegExp(`^Breach assessment updated \\(authority decision: (${DECISION}), data subjects decision: (${DECISION})\\)\\.$`),
    ([authority, subjects]) => translate("timelineText.breachDecisions", { authority: decisionText(authority), subjects: decisionText(subjects) })],
  [/^Incident closed$/, () => translate("timelineText.closed")],
  [/^Incident closed with closing review recorded\.$/, () => translate("timelineText.closedWithReview")],
  [/^Incident closed with closing review and (\d+) follow-up items?\.$/, ([count]) =>
    translate("timelineText.closedWithItems", { count: Number(count), total: formatCount(Number(count)) })],
  [/^Follow-up item completed$/, () => translate("timelineText.followUpCompleted")],
  [/^Owner changed$/, () => translate("ownerChanged")],
  [/^The previous owner handed it over\.$/, () => translate("timelineText.ownerHandedOver")],
  [/^Someone other than the previous owner changed it\.$/, () => translate("timelineText.ownerChangedByOther")],
  [/^Exercise record added$/, () => translate("timelineText.exerciseAdded")],
  [/^Exercise record updated$/, () => translate("timelineText.exerciseUpdated")],
  [/^Exercise approved$/, () => translate("timelineText.exerciseApproved")],
  [/^Exercise results and corrective actions approved\.$/, () => translate("timelineText.exerciseResultsApproved")],
  [new RegExp(`^Recovery time: ${RESULT} Recovery point: ${RESULT}$`), (parts) => translate("timelineText.results", {
    time: resultText(parts[0], parts[1], parts[2]), point: resultText(parts[3], parts[4], parts[5]),
  })],
  [new RegExp(`^(${LAW}) reporting applies$`), ([law]) => translate("timelineText.reportingApplies", { law })],
  [new RegExp(`^(${LAW}) reporting does not apply$`), ([law]) => translate("timelineText.reportingDoesNotApply", { law })],
  [new RegExp(`^(${LAW}) reporting was marked as (not )?applying to this incident\\.(?: Became aware: ${MOMENT}\\.)?(?: Classified as major: ${MOMENT}\\.)?(?: Handling ended: ${MOMENT}\\.)?$`),
    reportingDecisionText],
  [new RegExp(`^(${REPORT}) recorded$`), ([report = ""]) => translate("timelineText.reportRecorded", { report: reportFromWork(report) })],
  [new RegExp(`^(${REPORT}) taken back$`), ([report = ""]) => translate("timelineText.reportTakenBack", { report: reportFromWork(report) })],
  [new RegExp(`^The (${REPORT}) was sent on ${MOMENT}\\.(?: Latest update sent on ${MOMENT}\\.)?( This was after its deadline\\.)?$`),
    reportSentText],
  [new RegExp(`^The record that the (${REPORT}) was sent was taken back\\.$`), ([report = ""]) =>
    translate("timelineText.reportSentTakenBack", { report: reportFromWork(report) })],
  [/^Breach assessment entry redacted$/, () => translate("timelineText.breachRedacted")],
  [/^Notification entry redacted$/, () => translate("timelineText.notificationRedacted")],
  [/^Breach assessment correction redacted$/, () => translate("timelineText.breachCorrectionRedacted")],
  [/^Notification correction redacted$/, () => translate("timelineText.notificationCorrectionRedacted")],
  [/^Timeline entry redacted$/, () => translate("timelineText.entryRedacted")],
];

/**
 * A timeline entry's summary or text in the reader's language. The timeline is append-only and holds the server's own
 * entries as English sentences, so those are recognised here, older ones too. What a person wrote is shown as written.
 */
export function timelineText(text: string): string {
  if (i18n.language === "en") return text;
  for (const [sentence, say] of SENTENCES) {
    const match = sentence.exec(text);
    if (match) return say(match.slice(1));
  }
  return text;
}
