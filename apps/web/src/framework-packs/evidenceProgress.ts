import { translate } from "../i18n/controlsFrameworks";
import type { PackSummary } from "./transport";

export function evidenceParts(progress: NonNullable<PackSummary["evidenceProgress"]>) {
  const parts = [
    { part: "controls", short: translate("evidence"), header: translate("controlsWithEvidence"), label: translate("controlsWithCurrentEvidence"), data: progress.controls },
    { part: "checks", short: translate("testCountLabel"), header: translate("testsPassing"), label: translate("checksPassing"), data: progress.checks },
    { part: "policies", short: translate("policyCountLabel"), label: translate("policiesInForce"), data: progress.policies },
    { part: "documents", short: translate("documentCountLabel"), label: translate("evidenceDocumentsCollected"), data: progress.evidenceDocuments },
  ] as const;
  return parts.map((part) => ({ ...part, header: "header" in part ? part.header : part.short }));
}
