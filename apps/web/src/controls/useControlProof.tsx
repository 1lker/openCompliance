import { useQuery } from "@tanstack/react-query";
import { useEffect, type ReactElement } from "react";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import type { WorkspaceAccess } from "../api";
import { evidenceItemKeys } from "../evidence-items/queryKeys";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { testHref } from "../test-catalog/display";
import { formatCount, formatDate, formatLateness } from "../ui/format";
import { InlineFacts } from "../ui/layout";
import { goToSection } from "../ui/layout/OutcomePanel";
import { ProofRow } from "../ui/layout/ProofRows";
import { formatReviewInterval, nextReviewDate } from "./ControlFields";
import { controlSourceName, controlSourceSetup } from "./ControlHealthMark";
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

/** What a control's page lists beside its evidence items: work to do first (`needs`), and what stands (`proof`). */
export type ControlProof = {
  needs: ReactElement[];
  proof: ReactElement[];
  status: "loading" | "ready" | "error";
  retry: () => void;
};

/** The control's own tests, its late review, and whatever else its health counts, each as a row that leads to it. */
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

  const tests = query.data ?? [];
  const count = (result: ControlTest["result"]) => tests.filter((test) => test.result === result).length;
  const testRow = (test: ControlTest) => (
    <ProofRow key={`test:${test.provider}:${test.ruleId}`} {...checkReading(test.result)}
      title={test.title} detail={testSourceName(test.provider)}
      date={test.checkedAt} href={testHref(test.ruleId)} />
  );

  const { health } = control;
  const needs = tests.filter((test) => test.result !== "passed").map(testRow);
  if (health && query.data) {
    // Checks linked to this revision are counted with the tests; what the tests do not explain is theirs.
    const linked = [
      { key: "failed", tone: "danger", label: "failed", count: health.failedChecks - count("failed") },
      { key: "insufficient", tone: "gap", label: "insufficientEvidence", count: health.insufficientChecks - count("insufficient_evidence") },
      { key: "notReported", tone: "gap", label: "checkNotReported", count: health.notReportedChecks },
    ] as const;
    needs.push(...linked.filter((entry) => entry.count > 0).map((entry) => (
      <ProofRow key={`linked:${entry.key}`} tone={entry.tone} title={t("linkedChecks")} state={t(entry.label)}
        detail={t("checkCount", { count: entry.count, value: formatCount(entry.count) })}
        onOpen={() => goToSection(LINKED_CHECKS_HEADING_ID)} />
    )));
  }
  if (health && health.openRemediationCount > 0) {
    needs.push(<ProofRow key="remediation" tone="attention" title={t("sayNeedsWork", { count: health.openRemediationCount, formattedCount: formatCount(health.openRemediationCount) })}
      state={health.openRemediationDueOn ? t("due") : undefined} date={health.openRemediationDueOn} onOpen={onOpenReviews} />);
  }
  if (health?.sourceDisconnected) {
    needs.push(<ProofRow key="source" tone="attention" title={t("sayDisconnected", { name: controlSourceName(health.sourceProvider) })}
      href={controlSourceSetup(access, health.sourceProvider)} />);
  }
  const reviewDate = nextReviewDate(control);
  if (control.reviewState === "overdue" && reviewDate) {
    needs.push(<ProofRow key="review" tone="danger" isTimed title={t("reviewThisControl")}
      detail={<InlineFacts items={[formatReviewInterval(control.reviewIntervalMonths), t("wasDueDate", { date: formatDate(reviewDate) })]} />}
      state={formatLateness(reviewDate, new Date().toISOString()) ?? t("overdue")}
      action={onRecordReview && { label: t("record"), onClick: onRecordReview }} />);
  }
  return {
    needs,
    proof: tests.filter((test) => test.result === "passed").map(testRow),
    status: query.data ? "ready" : query.isError ? "error" : "loading",
    retry: () => void query.refetch(),
  };
}
