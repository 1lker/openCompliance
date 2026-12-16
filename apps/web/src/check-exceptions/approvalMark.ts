import { translate } from "../i18n/policiesRisksChecks";
import en from "../i18n/en/policies-risks-checks.json";

// Keep the English export for consumers outside the migrated screens.
export const NO_INDEPENDENT_APPROVER = en.exceptions.noIndependentApprover;

/** The role a decider held, after their name. A decision from before the role was recorded names none. */
export function decidedAsLabel(decidedAs: "operator" | "reviewer" | undefined): string | undefined {
  if (decidedAs === undefined) return undefined;
  return decidedAs === "reviewer" ? translate("exceptions.reviewer") : translate("exceptions.internalApprover");
}

/** The single-operator mark on a decided exception's record: who approved it without an independent approver. */
export function singleOperatorText(exception: {
  proposedByMemberId: string; ownerMemberId: string; decision: { decidedByMemberId: string } | null;
}): string {
  const decider = exception.decision?.decidedByMemberId;
  if (decider === exception.proposedByMemberId) return translate("exceptions.approvedByProposer");
  if (decider === exception.ownerMemberId) return translate("exceptions.approvedByOwner");
  return translate("exceptions.approvedByControlOwner");
}
