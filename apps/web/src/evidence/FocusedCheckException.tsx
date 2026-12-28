import { BackLink } from "../ui/layout/BackLink";
import { useTranslation } from "react-i18next";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useCallback, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { HistoricalSnapshotBody } from "../auditor-review/RevisionHistorySection";
import { loadReviewedEvidenceRevision } from "../auditor-review/transport";
import type { ReviewedEvidenceReceipt } from "../auditor-review/types";
import ExceptionGovernance from "../check-exceptions/ExceptionGovernance";
import { ExceptionOutcome } from "../check-exceptions/ExceptionOutcome";
import { ExceptionScopeError, loadCheckException, type ExceptionResponse } from "../check-exceptions/transport";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useRecordTitle } from "../ui/documentTitle";
import { Page, PageFailure } from "../ui/layout";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { views } from "../workspace-nav";
import type { ExceptionTarget } from "./exceptionRoute";
import { testTitle } from "../i18n/testTitles";

type State = { kind: "loading" | "error" | "unavailable" }
  | { kind: "ready"; receipt: ReviewedEvidenceReceipt; exception: ExceptionResponse };

export default function FocusedCheckException({ access, target, tabs, onAccessChange }: {
  access: WorkspaceAccess;
  target?: ExceptionTarget;
  tabs?: ReactNode;
  onAccessChange: (failure?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [state, setState] = useState<State>({ kind: "loading" });
  /** The exception as it was last read: the section below reads it again when it expires. */
  const [current, setCurrent] = useState<ExceptionResponse>();
  const [attempt, setAttempt] = useState(0);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const allowed = target && access.role === "operator" && access.workspaceId !== "demo";
  const { checkId, digest, exceptionId } = target ?? {};

  const unavailable = useCallback(() => setState({ kind: "unavailable" }), []);
  const revalidateSession = useCallback(async (error?: ApiError, signal?: AbortSignal) => {
    if (!signal?.aborted) {
      unavailable();
      if (error && (error.status === 401 || error.status === 403)) onAccessChange(error);
    }
    return true;
  }, [onAccessChange, unavailable]);

  useLayoutEffect(() => {
    if (!allowed || !checkId || !digest || !exceptionId) return;
    const controller = new AbortController();
    const signal = controller.signal;
    const scope = { access, checkId, digest, expectedExceptionId: exceptionId };
    setState({ kind: "loading" });
    setCurrent(undefined);

    async function read() {
      const exception = await loadCheckException(scope, withRequestTimeout(signal));
      if (signal.aborted) return;
      const receipt = await loadReviewedEvidenceRevision(scope.checkId, scope.digest, withRequestTimeout(signal), access.workspaceId);
      if (signal.aborted) return;
      if (receipt.evidence.status !== "failed") throw new ExceptionScopeError();
      setState({ kind: "ready", receipt, exception });
    }

    void read().catch((failure: unknown) => {
      if (signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        void revalidateSession(failure, signal);
        return;
      }
      if (failure instanceof ExceptionScopeError || (failure instanceof ApiError && [400, 404].includes(failure.status))) unavailable();
      else setState({ kind: "error" });
    });
    return () => controller.abort();
  }, [access, allowed, attempt, checkId, digest, exceptionId, revalidateSession, unavailable]);

  useLayoutEffect(() => {
    if (state.kind === "ready") headingRef.current?.focus();
  }, [state.kind]);

  useRecordTitle(state.kind === "ready" ? testTitle(state.receipt.evidence.title) : undefined);

  const retry = () => setAttempt((current) => current + 1);

  if (!allowed || state.kind === "unavailable") {
    const unavailableDescription = !target
      ? t("evidence.thisLinkDoesNotNameAValid")
      : access.workspaceId === "demo"
        ? t("evidence.exceptionEvidenceIsNotAvailableInThe")
        : t("evidence.thisExceptionCouldNotBeFoundIn");
    return (
      <Page type="register" tabs={tabs}>
        <EmptyState
          title={t("evidence.exceptionEvidenceUnavailable")}
          description={unavailableDescription}
          headingLevel={2}
          actions={<BackLink label={t("evidence.backToChecks")} href={views.evidence.href} variant="secondary" />}
        />
      </Page>
    );
  }

  const pageTitle = state.kind === "ready" ? testTitle(state.receipt.evidence.title) : t("evidence.exceptionEvidence");

  return (
    <Page
      type="record"
      breadcrumbs={(
        <Breadcrumbs label={t("evidence.exceptionEvidenceNavigation")}>
          <BreadcrumbItem href={views.evidence.href}>{t("evidence.evidence")}</BreadcrumbItem>
          <BreadcrumbItem isCurrent>{t("evidence.exceptionEvidence")}</BreadcrumbItem>
        </Breadcrumbs>
      )}
      title={pageTitle}
      headingId="focused-exception-heading"
      headingRef={headingRef}
    >
      {state.kind === "error" ? (
        <PageFailure
          kind="load"
          title={t("evidence.couldNotLoadExceptionEvidence")}
          description={t("evidence.tryAgain")}
          onRetry={retry}
        />
      ) : state.kind === "ready" && target ? (
        <>
          <ExceptionOutcome data={current ?? state.exception} />
          <HistoricalSnapshotBody receipt={state.receipt} headingLevel={2} />
          <ExceptionGovernance
            access={access}
            checkId={target.checkId}
            checkTitle={testTitle(state.receipt.evidence.title)}
            digest={target.digest}
            expectedExceptionId={target.exceptionId}
            initial={state.exception}
            historical
            factsPlacement="page"
            level={2}
            revalidateSession={revalidateSession}
            onCheckUnavailable={unavailable}
            onSaveRefused={onAccessChange}
            onRead={setCurrent}
            reloadEvidence={retry}
          />
        </>
      ) : (
        <PageSkeleton kind="record" label={t("evidence.loadingExceptionEvidence")} />
      )}
    </Page>
  );
}
