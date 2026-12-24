import { translate } from "../i18n/controlsFrameworks";
import { daysLate, formatCount } from "../ui/format";
import { controlSourceName, totalChecks } from "./ControlHealthMark";
import { nextReviewDate } from "./ControlFields";
import type { Control, ControlHealth } from "./transport";
import type { ControlProof } from "./useControlProof";

/** What is due about the control's review, or that no date is set. An upcoming review says nothing. */
function reviewSentence(control: Control): string | null {
  const date = nextReviewDate(control);
  if (!date) return translate("sayNoReview");
  if (control.reviewState === "due_soon") return translate("sayReviewSoon");
  if (control.reviewState !== "overdue") return null;
  // The server decides that the review is late; the browser only counts the days, and says none it can't count.
  const days = daysLate(date, new Date().toISOString());
  return days > 0 ? translate("sayReviewLateDays", { count: days, formattedCount: formatCount(days) }) : translate("sayReviewLate");
}

/** Whether a member disconnected the source of the control's automated test, or it was never connected. */
export function saySourceDisconnected(health: ControlHealth): string {
  return translate(health.sourceExplicitlyDisconnected ? "sayWasDisconnected" : "sayDisconnected", { name: controlSourceName(health.sourceProvider) });
}

/**
 * Where a control stands, in the words its page opens with: what holds it back, worst first, each from the server's own
 * counts, and only when nothing does, that its checks passed or its evidence is current. A state the server did not
 * send reads as not known. It says how many checks passed and never "all": a test whose source was never connected has
 * no place in these counts.
 */
export function controlSentence(control: Control, { testsWithoutResult, status }: Pick<ControlProof, "testsWithoutResult" | "status">): { lead: string; rest?: string } {
  if (control.retirement) return { lead: translate("sayRetired") };
  if (control.applicability === "excluded") return { lead: translate("sayExcluded") };
  const { health } = control;
  const review = reviewSentence(control);
  if (!health) return { lead: translate("sayUnknown"), rest: review ?? undefined };
  const total = totalChecks(health);
  const ofTotal = (value: number) => ({ count: value, value: formatCount(value), total: formatCount(total) });
  const counted = (count: number) => ({ count, formattedCount: formatCount(count) });
  const isBoth = health.failedChecks > 0 && health.insufficientChecks > 0;
  const problems = [
    status === "error" && translate("sayTestsUnread"),
    isBoth && translate("sayFailedAndInsufficient", {
      failed: formatCount(health.failedChecks), insufficient: formatCount(health.insufficientChecks), total: formatCount(total),
    }),
    !isBoth && health.failedChecks > 0 && translate("sayFailed", ofTotal(health.failedChecks)),
    !isBoth && health.insufficientChecks > 0 && translate("sayInsufficient", ofTotal(health.insufficientChecks)),
    health.notReportedChecks > 0 && translate("sayNotReported", ofTotal(health.notReportedChecks)),
    testsWithoutResult > 0 && translate("testsWithoutResult", counted(testsWithoutResult)),
    health.openRemediationCount > 0 && translate("sayNeedsWork", counted(health.openRemediationCount)),
    health.sourceDisconnected && saySourceDisconnected(health),
    health.missingRequiredItems > 0 && (health.totalRequiredItems === 1
      ? translate("sayMissingOnly")
      : translate("sayMissing", {
        ...counted(health.missingRequiredItems), total: formatCount(health.totalRequiredItems),
      })),
    health.state === "stale" && translate("sayStale"),
    // The server looks at the current revision alone, and a control's own tests are not evidence it asks a person for.
    health.state === "never_provided" && translate(total > 0 ? "sayOnlyChecks" : "sayNoEvidence"),
  ].filter((problem): problem is string => Boolean(problem));
  // What is in order stands alone when nothing holds the control back, and after tests without a result or unread ones.
  if (problems.length === 0 || ((testsWithoutResult > 0 || status === "error") && problems.length === 1)) {
    if (health.state === "due_soon") problems.push(translate("sayDueSoon"));
    else if (health.state === "current") problems.push(total > 0 ? translate("sayPassed", counted(total)) : translate("sayCurrent"));
    else if (problems.length === 0) problems.push(translate("sayUnknown"));
  }
  const [lead, ...rest] = problems;
  return { lead: lead!, rest: [...rest, review].filter(Boolean).join(" ") || undefined };
}
