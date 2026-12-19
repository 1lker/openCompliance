import { translate } from "../i18n/controlsFrameworks";
import type { PackSummary } from "./transport";

export function evidenceParts(progress: NonNullable<PackSummary["evidenceProgress"]>) {
  const parts = [
    { part: "controls", short: translate("evidence"), label: translate("controlsWithCurrentEvidence"), data: progress.controls },
    { part: "policies", short: translate("policyCountLabel"), label: translate("policiesInForce"), data: progress.policies },
    { part: "documents", short: translate("documentCountLabel"), label: translate("requiredDocumentsCollected"), data: progress.evidenceDocuments },
    { part: "checks", short: translate("testCountLabel"), label: translate("pinnedTestsPassing"), data: progress.checks },
  ] as const;
  return parts.filter(({ data }) => data.total > 0);
}
