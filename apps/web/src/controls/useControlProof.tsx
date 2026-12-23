import { useQuery } from "@tanstack/react-query";
import { useEffect, type ReactElement } from "react";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { testTitle } from "../i18n/testTitles";
import type { WorkspaceAccess } from "../api";
import { evidenceItemKeys } from "../evidence-items/queryKeys";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { testHref } from "../test-catalog/display";
import { formatCount, formatDate, formatLateness } from "../ui/format";
import { InlineFacts } from "../ui/layout";
import type { GroupTone } from "../ui/layout/GroupMark";
import { goToSection } from "../ui/layout/OutcomePanel";
import { ProofRow } from "../ui/layout/ProofRows";
import { formatReviewInterval, nextReviewDate } from "./ControlFields";
import { controlSourceSetup } from "./ControlHealthMark";
import { saySourceDisconnected } from "./controlSentence";
import { listControlTests, testSourceName, type ControlTest } from "./controlTestsTransport";
import type { Control, ControlCheckStatus } from "./transport";

/** The linked checks' own section on the control's page, which the row that counts them goes to. */
export const LINKED_CHECKS_HEADING_ID = "linked-evidence-heading";

/** A check's result as a row's mark and words. */
const RESULTS = {
  failed: { tone: "danger", label: "failed" },
  insufficient_evidence: { tone: "gap", label: "insufficientEvidence" },
  passed: { tone: "good", label: "passed" },
  not_applicable: { tone: "idle", label: "notApplicableText" },
} as const;

/** The mark and the words of a check's result on a `ProofRow`. */
export function checkReading(result: ControlCheckStatus) {
  const { tone, label } = RESULTS[result];
  return { tone, state: translate(label) };
}

/** One of the control's own tests as a row that opens it on the Tests page. */
export function controlTestRow(test: ControlTest) {
  return (
    <ProofRow key={`test:${test.provider}:${test.ruleId}`} {...checkReading(test.result)}
      title={testTitle(test.title)} detail={testSourceName(test.provider)}
      date={test.checkedAt} href={testHref(test.ruleId)} />
  );
}

/** What a control's page lists beside its evidence items. */
export type ControlProof = {
  /** The health the page speaks of: the one read with the tests, and until then the control's own. */
  health: Control["health"];
  tests: ControlTest[];
  /** What else holds the control back, each as a row that leads to it. */
  needs: ReactElement[];
  /** The passing checks linked to the control, counted in one row. */
  proof: ReactElement[];
  /** How many of the control's tests ran but have no result to count now. */
  testsWithoutResult: number;
  status: "loading" | "ready" | "error";
  /** The last read again failed, so what the page says can be older than the member's own change. */
  isOutdated: boolean;
  retry: () => void;
};

/** The control's own tests, its late review, and whatever else its health counts. */
export function useControlProof({ access, control, isEnabled, onAccessError, onRecordReview, onOpenReviews }: {
  access: WorkspaceAccess;
  control: Control;
  /** Whether the tab that shows the rows is open. */
  isEnabled: boolean;
  onAccessError: (failure: unknown) => boolean;
  /** Left out for someone who may not record a review. */
  onRecordReview?: () => void;
  onOpenReviews: () => void;
}): ControlProof {
  const { t } = useTranslation("controls-frameworks");
  const query = useQuery({
    queryKey: evidenceItemKeys.tests(access, control.id),
    queryFn: ({ signal }) => listControlTests(access, control.id, withRequestTimeout(signal)),
    enabled: isEnabled,
  });
  const failure = query.error;
  useEffect(() => { if (failure && !isAuthError(failure)) onAccessError(failure); }, [failure, onAccessError]);

  const tests = query.data?.tests ?? [];
  const health = query.data?.health ?? control.health;
  // A retired or excluded control asks for nothing: its late review and its missing source are no work.
  const isSettled = Boolean(control.retirement) || control.applicability === "excluded";
  const needs: ReactElement[] = [];
  const proof: ReactElement[] = [];
  if (query.data) {
    // The health counts these tests and the linked checks, read in one go: what the tests leave over is the linked checks'.
    const { health: counted } = query.data;
    const count = (result: ControlTest["result"]) => tests.filter((test) => test.result === result).length;
    const linkedRow = (key: string, tone: GroupTone, state: string, checks: number) => (
      <ProofRow key={`linked:${key}`} tone={tone} title={t("linkedChecks")} state={state}
        detail={t("checkCount", { count: checks, value: formatCount(checks) })}
        onOpen={() => goToSection(LINKED_CHECKS_HEADING_ID)} />
    );
    const failed = counted.failedChecks - count("failed");
    const insufficient = counted.insufficientChecks - count("insufficient_evidence");
    const passed = counted.passedChecks - count("passed");
    if (failed > 0) needs.push(linkedRow("failed", "danger", t("failed"), failed));
    if (insufficient > 0) needs.push(linkedRow("insufficient", "gap", t("insufficientEvidence"), insufficient));
    if (counted.notReportedChecks > 0) needs.push(linkedRow("notReported", "gap", t("checkNotReported"), counted.notReportedChecks));
    if (passed > 0) proof.push(linkedRow("passed", "good", t("passed"), passed));
  }
  if (health && health.openRemediationCount > 0) {
    needs.push(<ProofRow key="remediation" tone={isSettled ? "idle" : "attention"} title={t("sayNeedsWork", { count: health.openRemediationCount, formattedCount: formatCount(health.openRemediationCount) })}
      state={health.openRemediationDueOn ? t("due") : undefined} date={health.openRemediationDueOn} onOpen={onOpenReviews} />);
  }
  if (health?.sourceDisconnected && !isSettled) {
    needs.push(<ProofRow key="source" tone="attention" title={saySourceDisconnected(health)}
      href={controlSourceSetup(access, health.sourceProvider)} />);
  }
  const reviewDate = nextReviewDate(control);
  if (control.reviewState === "overdue" && reviewDate && !isSettled) {
    needs.push(<ProofRow key="review" tone="danger" isTimed title={t("reviewThisControl")}
      detail={<InlineFacts items={[formatReviewInterval(control.reviewIntervalMonths), t("wasDueDate", { date: formatDate(reviewDate) })]} />}
      state={formatLateness(reviewDate, new Date().toISOString()) ?? t("overdue")}
      action={onRecordReview && { label: t("record"), onClick: onRecordReview }} />);
  }
  return {
    health,
    tests,
    needs,
    proof,
    testsWithoutResult: query.data?.testsWithoutResult ?? 0,
    status: query.data ? "ready" : query.isError ? "error" : "loading",
    isOutdated: query.isRefetchError,
    retry: () => void query.refetch(),
  };
}
