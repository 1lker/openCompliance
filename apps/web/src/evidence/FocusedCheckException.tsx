import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { snapshotDetailFacts, snapshotFacts, SnapshotRegions } from "../auditor-review/RevisionHistorySection";
import { loadReviewedEvidenceRevision } from "../auditor-review/transport";
import type { ReviewedEvidenceReceipt } from "../auditor-review/types";
import ExceptionGovernance, { exceptionLeadFacts, exceptionOtherFacts } from "../check-exceptions/ExceptionGovernance";
import {
  ExceptionScopeError, loadCheckException, type CheckException, type ExceptionResponse,
} from "../check-exceptions/transport";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useRecordTitle } from "../ui/documentTitle";
import { Facts, Page, PageFailure, splitFacts } from "../ui/layout";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { views } from "../workspace-nav";
import type { ExceptionTarget } from "./exceptionRoute";

type State = { kind: "loading" | "error" | "unavailable" }
  | { kind: "ready"; receipt: ReviewedEvidenceReceipt; exception: ExceptionResponse };

export default function FocusedCheckException({ access, target, tabs, onAccessChange }: {
  access: WorkspaceAccess;
  target?: ExceptionTarget;
  tabs?: ReactNode;
  onAccessChange: (failure?: ApiError) => void;
}) {
  const [state, setState] = useState<State>({ kind: "loading" });
  // The exception as the governance region last read it; the strip and Details follow it after a reload or a save.
  const [current, setCurrent] = useState<CheckException>();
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

  useRecordTitle(state.kind === "ready" ? state.receipt.evidence.title : undefined);

  const retry = () => setAttempt((current) => current + 1);

  if (!allowed || state.kind === "unavailable") {
    const unavailableDescription = !target
      ? "This link does not name a valid exception."
      : access.workspaceId === "demo"
        ? "Exception evidence is not available in the public demo."
        : "This exception could not be found in the current workspace.";
    return (
      <Page type="register" tabs={tabs}>
        <EmptyState
          title="Exception evidence unavailable"
          description={unavailableDescription}
          headingLevel={2}
          actions={<Button label="Back to checks" href={views.evidence.href} variant="secondary" />}
        />
      </Page>
    );
  }

  const pageTitle = state.kind === "ready" ? state.receipt.evidence.title : "Exception evidence";
  const proposal = state.kind === "ready" ? current ?? state.exception.exception ?? undefined : undefined;
  // One strip of the exception's and the check's leading facts; every other fact opens under Details.
  const facts = state.kind === "ready" ? splitFacts(
    <>
      {proposal && exceptionLeadFacts(proposal)}
      {snapshotFacts(state.receipt.evidence)}
      {proposal && exceptionOtherFacts(proposal)}
    </>,
  ) : undefined;

  return (
    <Page
      type="record"
      breadcrumbs={(
        <Breadcrumbs label="Exception evidence navigation">
          <BreadcrumbItem href={views.evidence.href}>Evidence</BreadcrumbItem>
          <BreadcrumbItem isCurrent>Exception evidence</BreadcrumbItem>
        </Breadcrumbs>
      )}
      title={pageTitle}
      headingId="focused-exception-heading"
      headingRef={headingRef}
      facts={facts ? <Facts aria-label="Exception facts">{facts.strip}</Facts> : undefined}
    >
      {state.kind === "error" ? (
        <PageFailure
          kind="load"
          title="Could not load exception evidence."
          description="Try again."
          onRetry={retry}
        />
      ) : state.kind === "ready" && target ? (
        <>
          <SnapshotRegions evidence={state.receipt.evidence} headingLevel={2} />
          <ExceptionGovernance
            access={access}
            checkId={target.checkId}
            checkTitle={state.receipt.evidence.title}
            digest={target.digest}
            expectedExceptionId={target.exceptionId}
            initial={state.exception}
            historical
            factsPlacement="page"
            level={2}
            revalidateSession={revalidateSession}
            onCheckUnavailable={unavailable}
            reloadEvidence={retry}
            onProposalChange={setCurrent}
          />
          <Collapsible
            defaultIsOpen={false}
            trigger={<Text as="span" type="label" weight="semibold">Details</Text>}
          >
            <Facts placement="pane" aria-label="Exception details">
              {facts?.details}
              {snapshotDetailFacts(state.receipt)}
            </Facts>
          </Collapsible>
        </>
      ) : (
        <PageSkeleton kind="record" label="Loading exception evidence" />
      )}
    </Page>
  );
}
