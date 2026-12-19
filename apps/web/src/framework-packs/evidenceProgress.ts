import { translate } from "../i18n/controlsFrameworks";
import type { PackSummary } from "./transport";

export function evidenceParts(progress: NonNullable<PackSummary["evidenceProgress"]>) {
  return [
    { part: "controls", label: translate("controlsWithCurrentEvidence"), data: progress.controls },
    { part: "policies", label: translate("policiesInForce"), data: progress.policies },
    { part: "documents", label: translate("requiredDocumentsCollected"), data: progress.evidenceDocuments },
    { part: "checks", label: translate("pinnedTestsPassing"), data: progress.checks },
  ] as const;
}
