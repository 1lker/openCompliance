import { translate } from "../i18n/controlsFrameworks";
import type { PackSummary } from "./transport";

export function evidenceParts(progress: NonNullable<PackSummary["evidenceProgress"]>) {
  return [
    { part: "controls", short: translate("evidence"), label: translate("controlsWithCurrentEvidence"), data: progress.controls },
    { part: "checks", short: translate("testCountLabel"), label: translate("checksPassing"), data: progress.checks },
    { part: "policies", short: translate("policyCountLabel"), label: translate("policiesInForce"), data: progress.policies },
    { part: "documents", short: translate("documentCountLabel"), label: translate("evidenceDocumentsCollected"), data: progress.evidenceDocuments },
  ] as const;
}
