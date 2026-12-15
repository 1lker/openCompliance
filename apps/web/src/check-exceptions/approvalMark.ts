/** The single-operator mark where a line has room only for the fact, the same words as a policy review's. */
export const NO_INDEPENDENT_APPROVER = "No independent approver";

/** The role a decider held, after their name. A decision from before the role was recorded names none. */
export function decidedAsLabel(decidedAs: "operator" | "reviewer" | undefined): string | undefined {
  if (decidedAs === undefined) return undefined;
  return decidedAs === "reviewer" ? "External reviewer" : "Internal approver";
}

/** The single-operator mark on a decided exception's record: who approved it without an independent approver. */
export function singleOperatorText(exception: {
  proposedByMemberId: string; ownerMemberId: string; decision: { decidedByMemberId: string } | null;
}): string {
  const decider = exception.decision?.decidedByMemberId;
  const who = decider === exception.proposedByMemberId ? "the proposer"
    : decider === exception.ownerMemberId ? "the owner" : "a control owner";
  return `${NO_INDEPENDENT_APPROVER}: ${who} approved this exception.`;
}
