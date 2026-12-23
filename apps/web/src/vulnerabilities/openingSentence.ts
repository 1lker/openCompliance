import { dateLabel, translate } from "../i18n/securityOperations";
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

export function vulnerabilityOpening(vulnerability: Vulnerability): VulnerabilityOpening {
  const due = { date: dateLabel(vulnerability.dueDate) };
  switch (vulnerability.status) {
    case "fixed":
      if (vulnerability.closedTimeliness === "late") return { strong: say("fixedLate"), calm: [say("wasDue", due)] };
      return {
        strong: say(vulnerability.closedTimeliness === "on_time" ? "fixedOnTime" : "fixed"),
        // A late fix stays on the record after the vulnerability was reopened and fixed again.
        calm: vulnerability.everClosedLate ? [say("earlierLate")] : [],
      };
    case "accepted": {
      const expiresOn = vulnerability.acceptance?.expiresOn;
      return {
        strong: expiresOn ? say("acceptedUntil", { date: dateLabel(expiresOn) }) : say("accepted"),
        calm: [say("notFixed")],
      };
    }
    case "false_positive":
      return { strong: say("falsePositive"), calm: [] };
    default: {
      const isLate = vulnerability.timeliness === "open_past_due";
      return {
        strong: say(isLate ? "openLate" : vulnerability.status === "in_progress" ? "inProgress" : "open"),
        calm: [say(isLate ? "wasDue" : "due", due), ...waitingProposals(vulnerability)],
      };
    }
  }
}
