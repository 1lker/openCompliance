/**
 * PREVIEW FIXTURE: sample history for the Home stat cards.
 *
 * The API keeps no history of check counts yet, so these series are made up here: each one ends at
 * today's real value (passed in from the live read) and walks back to plausible earlier readings. Replace with a
 * history endpoint before this leaves preview.
 */
/** Sample weekly counts for one check result over the last 8 weeks, ending at today's real `count` (fixture). */
export function checkResultHistory(result: "failed" | "insufficient_evidence" | "passed" | "not_applicable", count: number): number[] {
  const earlier: Record<typeof result, readonly number[]> = {
    failed: [0, 0, 1, 2, 2, 2, 2],
    insufficient_evidence: [2, 2, 1, 1, 0, 0, 0],
    passed: [0, 0, 0, 0, 0, 1, 0],
    not_applicable: [0, 0, 0, 0, 0, 0, 0],
  };
  return [...earlier[result], count];
}
