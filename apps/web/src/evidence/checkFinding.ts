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
function restatesTest(check: Pick<Check, "title" | "description" | "rule">): boolean {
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

/** Connectors whose failed checks are summarised by what the run found, not by what the test looks at. */
const FINDING_PROVIDERS = ["bitbucket", "digitalocean", "kubernetes", "mongodb_atlas", "render", "snowflake"];

/** Connectors whose summary also says what could not be read when a check is undecided; the others may only count there. */
const GAP_PROVIDERS = ["email_domain", "entra", "okta", "websites"];

/** Single rules of other connectors that do both, by the start of their check IDs; the public demo's have no source. */
const GAP_CHECK_IDS = ["demo-change-", "github-approval-", "slack-owner-admin-count-"];

/** Single rules that state only a failure's finding there. */
const FINDING_CHECK_IDS = [
  "cloudflare-super-admin-count-", "google-alert-center-triage-", "jumpcloud-admin-mfa-", "jumpcloud-users-mfa-",
  "microsoft-defender-endpoint-alerts-triaged-", "microsoft-defender-endpoint-incidents-handled-",
];

/**
 * Rules left out of their connector's: Okta's administrator rule names who it looked at, and its super administrator
 * count can fail with a count inside the allowed range, because too few of them can sign in. Render's administrator
 * count and DigitalOcean's posture scan print the settings they were compared with.
 */
const NEUTRAL_CHECK_IDS = ["do-cspm-scan-", "okta-admin-mfa-", "okta-super-admin-count-", "render-admin-count-"];

/**
 * Connectors whose summary only names what was looked at, and the label of the observation that counts it. That
 * observation gives the counts in its first sentence and what they mean for the test after it.
 */
const COUNT_OBSERVATIONS: ReadonlyMap<string, readonly string[]> = new Map([
  ["auth0", ["MFA policy"]],
  ["clerk", ["Members in scope"]],
  ["confluence", ["Spaces in scope"]],
  ["fleet", ["Computers in scope"]],
  ["intune", [
    "Anti-malware compliance policy summary", "Disk encryption summary", "Microsoft Defender Tamper Protection summary",
    "Microsoft Defender protection state summary",
  ]],
  ["jamf_pro", ["Managed Macs in scope"]],
  ["jumpcloud", ["Managed computers in scope"]],
  ["kandji", ["Managed Macs in scope"]],
  ["notion", ["Members in scope"]],
  ["personio", ["People in scope"]],
  ["hibob", ["People in scope"]],
  ["qualys_vmdr", ["In-scope hosts", "Open Qualys VMDR findings in scope"]],
  ["sentinelone", ["Agents in scope"]],
  ["sentry", ["Members in scope"]],
  ["snyk", ["In-scope repositories", "Open Snyk findings in scope"]],
  ["tailscale", ["Devices in scope"]],
  ["tenable_vm", ["In-scope assets", "Open Tenable VM findings in scope"]],
  ["zendesk", ["Team members in scope"]],
]);

/** The counts that open such an observation; Tenable adds how many of its scans are set up. */
const COUNTS = /^[^.]*\.\s+(?:Configured scans: [^.]*\.\s+)?/;

/** What a failed check's count observation says after its counts. */
function countedFinding(check: Check): Finding | undefined {
  const labels = check.source ? COUNT_OBSERVATIONS.get(check.source.provider) : undefined;
  const detail = check.observations.find(({ label }) => labels?.includes(label))?.detail ?? "";
  const counts = COUNTS.exec(detail);
  const text = counts ? detail.slice(counts[0].length).trim() : "";
  return text ? { text, from: "count", observations: [] } : undefined;
}

/**
 * Whether a check's summary is known to state its finding, or what could not be read when it is undecided. Most
 * connectors describe the test there, which reads as a pass under a failure, so a source counts only when it is named
 * here. One that quotes the rule never does.
 */
function summaryStatesFinding(check: Check): boolean {
  const rule = check.rule?.trim();
  if (isImportedCheck(check) || (rule && check.description?.includes(rule))) return false;
  if (NEUTRAL_CHECK_IDS.some((prefix) => check.id.startsWith(prefix))) return false;
  const failed = check.status === "failed";
  const checkIds = failed ? [...GAP_CHECK_IDS, ...FINDING_CHECK_IDS] : GAP_CHECK_IDS;
  const providers: readonly string[] = failed ? [...GAP_PROVIDERS, ...FINDING_PROVIDERS] : GAP_PROVIDERS;
  return checkIds.some((prefix) => check.id.startsWith(prefix))
    || (check.source != null && providers.includes(check.source.provider));
}

/**
 * The whole summary that email domain and GitHub approval checks carried until 12 December 2026. It names the test and
 * the domain or pull request and nothing that was found, and stored checks keep it.
 */
const OLD_NEUTRAL_SUMMARIES = [
  /^(?:SPF record published at|SPF final all mechanism of|SPF DNS lookups needed by|DKIM keys published for|DKIM key strength for|DMARC record covering|DMARC policy applying to|DMARC subdomain policy of|DMARC \S+ report address of|DMARC report destinations of) \S+\.$/,
  /^Parked domain \S+ refuses mail\.$/,
  /^(?:Approval evidence for GitHub|Synthetic approval evidence for) pull request #\d+\.$/,
];

/**
 * What a failed check found, for its own page: its summary counts only when its source writes a finding there; the
 * sources that write it beside their counts are read there.
 */
export function openingFinding(check: Check): Finding | undefined {
  if (!summaryStatesFinding(check)) return countedFinding(check) ?? failingFinding({ ...check, description: "" });
  return check.source?.provider === "email_domain" ? emailDomainFinding(check) : failingFinding(check);
}

/** What a failed email domain test found. A finding may open with the test's name there: "DKIM key strength for … is below …". */
export function emailDomainFinding(check: FindingInput): Finding | undefined {
  return failingFinding(check, true);
}

/** The parts of a check, or of a connector's own result, that its finding is read from. */
type FindingInput = Pick<Check, "title" | "description" | "rule"> & {
  observations: readonly Pick<Check["observations"][number], "label" | "detail">[];
};

/** What a redacted copy of a receipt holds in place of a hidden value. */
export const REDACTED_VALUE = "[REDACTED]";

/** What a failed check found: the finding in words, where it was read, and those observations (none for a summary or a count). */
export type Finding = { text: string; from: "parts" | "summary" | "observation" | "count"; observations: string[] };

/**
 * What a failed check found, from the check itself: the parts that did not pass, the check's own summary when it
 * states the finding, or its only observation. Undefined when none of them can tell (a summary that only restates the
 * test, over several observations that do not say which one failed).
 */
function failingFinding(check: FindingInput, mayOpenWithTitle = false): Finding | undefined {
  const failing = check.observations
    .map((observation) => ({ observation, part: partOf(observation.detail) }))
    .filter(({ part }) => part.passed === false);
  if (failing.length > 0) {
    return {
      text: failing.map(({ observation, part }) => `${observation.label}: ${part.text.trim()}`).join(" "),
      from: "parts",
      observations: failing.map(({ observation }) => observation.label),
    };
  }
  const description = check.description?.trim() ?? "";
  const isNeutral = OLD_NEUTRAL_SUMMARIES.some((summary) => summary.test(description))
    || (!mayOpenWithTitle && restatesTest(check));
  if (description && !isNeutral) return { text: description, from: "summary", observations: [] };
  const only = check.observations.length === 1 ? check.observations[0]! : undefined;
  const text = only ? partOf(only.detail).text.trim() : "";
  return only && text && text !== REDACTED_VALUE ? { text, from: "observation", observations: [only.label] } : undefined;
}
