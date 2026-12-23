import { queryOptions } from "@tanstack/react-query";
import { loadCheckDetail, type Check, type WorkspaceAccess } from "../api";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";

export class CheckScopeError extends Error {
  constructor() {
    super("Check response does not match the signed-in workspace scope");
    this.name = "CheckScopeError";
  }
}

/** One check as the API sends it, refused when the answer belongs to another member or workspace. */
export function checkDetailQuery(access: WorkspaceAccess, checkId: string) {
  return queryOptions({
    queryKey: ["check-detail", ...sessionScopeKey(access), checkId],
    queryFn: async ({ signal }) => {
      const detail = await loadCheckDetail(checkId, withRequestTimeout(signal));
      if (detail.access != null && !sameMemberScope(detail.access, access)) {
        throw new CheckScopeError();
      }
      return detail.check;
    },
    retry: false,
  });
}

/** The closing sentence some connectors write on each part of a check: the part's own outcome. */
const PART_OUTCOME = /\s*This part (passed|did not pass)\.\s*$/;

/** An observation's finding without its closing outcome sentence, and that outcome when it states one. */
export function partOf(detail: string): { text: string; passed?: boolean } {
  const match = PART_OUTCOME.exec(detail);
  if (!match) return { text: detail };
  return { text: detail.slice(0, match.index), passed: match[1] === "passed" };
}

/**
 * Whether a check's summary only restates its test: it opens with the test's own name ("No S3 bucket allows public
 * access for AWS account …") or is the rule itself, so under a failure it would read as a pass.
 */
export function restatesTest(check: Pick<Check, "title" | "description" | "rule">): boolean {
  const description = check.description?.trim().toLocaleLowerCase() ?? "";
  return description.startsWith(check.title.trim().toLocaleLowerCase())
    || (check.rule != null && description === check.rule.trim().toLocaleLowerCase());
}

/** The ID prefix the API gives a check that came from a Prowler report. */
const PROWLER_CHECK_ID = "prowler-";

/** A check that came from a Prowler report or a script: its summary describes the test, never what the run found. */
export function isImportedCheck(check: Pick<Check, "id" | "selfReported">): boolean {
  return check.selfReported != null || check.id.startsWith(PROWLER_CHECK_ID);
}

/** The end of a sentence, so that what stands before it is whole. */
const SENTENCE_END = /[.!?\u3002]$/;

/**
 * A check's summary beside its rule, which stands in its own section: what the summary says before or after the whole
 * rule. A summary that only mentions the rule inside a sentence stays as it was written.
 */
export function summaryBesideRule(check: Pick<Check, "description" | "rule">): { text: string; hadRule: boolean } {
  const text = check.description?.trim() ?? "";
  const rule = check.rule?.trim() ?? "";
  if (!rule) return { text, hadRule: false };
  if (text === rule) return { text: "", hadRule: true };
  if (text.endsWith(rule)) {
    const before = text.slice(0, -rule.length).trim();
    if (SENTENCE_END.test(before)) return { text: before, hadRule: true };
  }
  if (text.startsWith(rule) && SENTENCE_END.test(rule)) return { text: text.slice(rule.length).trim(), hadRule: true };
  return { text, hadRule: false };
}

/**
 * What a failed check found, for the sentence that opens its page. The summary counts only when it can state a finding:
 * one that quotes the rule, or that describes an imported test, says what should be true and would read as a pass.
 */
export function openingFinding(check: Check): Finding | undefined {
  const rule = check.rule?.trim();
  const statesTest = isImportedCheck(check) || (!!rule && check.description?.includes(rule));
  return failingFinding(statesTest ? { ...check, description: "" } : check);
}

/** What a failed check found: the finding in words, and the observations it was read from (none for a summary). */
export type Finding = { text: string; observations: string[] };

/**
 * What a failed check found, from the check itself: the parts that did not pass, the check's own summary when it
 * states the finding, or its only observation. Undefined when none of them can tell (a summary that only restates the
 * test, over several observations that do not say which one failed).
 */
export function failingFinding(check: Pick<Check, "title" | "description" | "rule"> & {
  observations: readonly Pick<Check["observations"][number], "label" | "detail">[];
}): Finding | undefined {
  const failing = check.observations
    .map((observation) => ({ observation, part: partOf(observation.detail) }))
    .filter(({ part }) => part.passed === false);
  if (failing.length > 0) {
    return {
      text: failing.map(({ observation, part }) => `${observation.label}: ${part.text.trim()}`).join(" "),
      observations: failing.map(({ observation }) => observation.label),
    };
  }
  const description = check.description?.trim() ?? "";
  if (description && !restatesTest(check)) return { text: description, observations: [] };
  const only = check.observations.length === 1 ? check.observations[0]! : undefined;
  const text = only ? partOf(only.detail).text.trim() : "";
  return only && text ? { text, observations: [only.label] } : undefined;
}
