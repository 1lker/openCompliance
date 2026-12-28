import { dateLabel, translate } from "../i18n/securityOperations";
import { severityLabels, VULNERABILITY_SEVERITIES } from "./labels";
import type { Vulnerability } from "./types";

/** What a vulnerability's record page says first: where it stands, then what still waits or is missing. */
export type VulnerabilityOpening = {
  strong: string;
  calm: string[];
};

const say = (key: string, values: Record<string, string> = {}) => translate(`vulnerabilities.opening.${key}`, values);

/** A proposal nobody has decided yet: it changes nothing about the state until someone does. */
function waitingProposals(vulnerability: Vulnerability): string[] {
  return [
    vulnerability.acceptance?.state === "pending" ? say("acceptanceWaits") : null,
    vulnerability.falsePositiveProposal?.state === "pending" ? say("falsePositiveWaits") : null,
  ].filter((sentence) => sentence !== null);
}

/**
 * Says that the source was seen rating it higher after the standing decision. `sourceSeverityAt` is when the register
 * noticed the source's current severity, not when the source changed it, so the sentence claims no more than that.
 */
function raisedSince(vulnerability: Vulnerability, decidedAt: string | undefined): string[] {
  const { severity, sourceSeverity, sourceSeverityAt } = vulnerability;
  // The list runs from the most severe down.
  const rank = (value: Vulnerability["severity"]) => VULNERABILITY_SEVERITIES.indexOf(value);
  if (!sourceSeverity || !sourceSeverityAt || !decidedAt || rank(sourceSeverity) >= rank(severity)) return [];
  if (Date.parse(sourceSeverityAt) <= Date.parse(decidedAt)) return [];
  return [translate("vulnerabilities.sourceRaisedSinceDecision", { severity: severityLabels[sourceSeverity] })];
}

/** The source dropped an unfixed finding without calling it fixed, so only a person can say what became of it. */
function noLongerListed({ sourceUnlistedAt, scannerName }: Vulnerability): string[] {
  return sourceUnlistedAt && scannerName ? [say("unlisted", { scanner: scannerName })] : [];
}

/** `isDecider`: the reader opened the page to decide the waiting acceptance proposal, so that comes first. */
export function vulnerabilityOpening(vulnerability: Vulnerability, isDecider = false): VulnerabilityOpening {
  const due = { date: dateLabel(vulnerability.dueDate) };
  switch (vulnerability.status) {
    case "fixed":
      // The scan closed it: nobody recorded a fix, and the person on record only imported the file.
      if (vulnerability.closureScanBatchId) {
        return {
          strong: say("byScan"),
          calm: vulnerability.closedTimeliness === "late" ? [say("closedLate"), say("wasDue", due)]
            : vulnerability.closedTimeliness === "on_time" ? [say("closedOnTime")] : [],
        };
      }
      if (vulnerability.closedTimeliness === "late") return { strong: say("fixedLate"), calm: [say("wasDue", due)] };
      return {
        strong: say(vulnerability.closedTimeliness === "on_time" ? "fixedOnTime" : "fixed"),
        calm: [],
      };
    case "accepted": {
      const expiresOn = vulnerability.acceptance?.expiresOn;
      return {
        strong: expiresOn ? say("acceptedUntil", { date: dateLabel(expiresOn) }) : say("accepted"),
        calm: [say("notFixed"), ...raisedSince(vulnerability, vulnerability.acceptance?.decision?.decidedAt)],
      };
    }
    case "false_positive":
      return { strong: say("falsePositive"), calm: raisedSince(vulnerability, vulnerability.falsePositiveProposal?.decision?.decidedAt) };
    default: {
      const isLate = vulnerability.timeliness === "open_past_due";
      const state = say(isLate ? "openLate" : vulnerability.status === "in_progress" ? "inProgress" : "open");
      const deadline = say(isLate ? "wasDue" : "due", due);
      if (isDecider) return { strong: say("acceptanceWaits"), calm: [state, deadline] };
      const waiting = waitingProposals(vulnerability);
      // A late fix stays on the record after the vulnerability was reopened.
      const earlier = waiting.length === 0 && vulnerability.everClosedLate ? [say("earlierLate")] : [];
      return { strong: state, calm: [deadline, ...noLongerListed(vulnerability), ...waiting, ...earlier] };
    }
  }
}
