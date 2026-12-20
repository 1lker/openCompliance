import { translate } from "../i18n/controlsFrameworks";
import type { PackSummary } from "./transport";

export function evidenceParts(progress: NonNullable<PackSummary["evidenceProgress"]>) {
  return [
    { part: "controls", header: translate("controlsWithEvidence"), label: translate("controlsWithCurrentEvidence"), data: progress.controls },
    { part: "checks", header: translate("testsPassing"), label: translate("checksPassing"), data: progress.checks },
    { part: "policies", header: translate("policyCountLabel"), label: translate("policiesInForce"), data: progress.policies },
    { part: "documents", header: translate("documentCountLabel"), label: translate("evidenceDocumentsCollected"), data: progress.evidenceDocuments },
  ] as const;
}
