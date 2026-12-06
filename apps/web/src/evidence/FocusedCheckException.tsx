import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Spinner } from "@astryxdesign/core/Spinner";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { HistoricalSnapshotPanel } from "../auditor-review/RevisionHistorySection";
import { loadReviewedEvidenceRevision } from "../auditor-review/transport";
import type { ReviewedEvidenceReceipt } from "../auditor-review/types";
import ExceptionGovernance from "../check-exceptions/ExceptionGovernance";
import { ExceptionScopeError, loadCheckException, type ExceptionResponse } from "../check-exceptions/transport";
import { bounded } from "../program-scope/useScopeRecords";
import type { ExceptionTarget } from "./exceptionRoute";
import { useRecordTitle } from "../ui/documentTitle";

type State = { kind: "loading" | "error" | "unavailable" }
  | { kind: "ready"; receipt: ReviewedEvidenceReceipt; exception: ExceptionResponse };

export default function FocusedCheckException({ access, target, onAccessChange }: {
  access: WorkspaceAccess;
  target?: ExceptionTarget;
  onAccessChange: (failure?: ApiError) => void;
}) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const heading = useRef<HTMLHeadingElement>(null);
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

    async function read() {
      const exception = await loadCheckException(scope, bounded(signal));
      if (signal.aborted) return;
      const receipt = await loadReviewedEvidenceRevision(scope.checkId, scope.digest, bounded(signal), access.workspaceId);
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
    if (state.kind === "ready") heading.current?.focus();
  }, [state.kind]);

  useRecordTitle(state.kind === "ready" ? state.receipt.evidence.title : undefined);

  const retry = () => setAttempt((current) => current + 1);
  return (
    <VStack as="section" aria-labelledby="focused-exception-heading" gap={4} style={{ overflowWrap: "anywhere" }}>
      <VStack hAlign="start"><Link href="/" hasUnderline>Back to overview</Link></VStack>
      <Heading level={2} id="focused-exception-heading" ref={heading} tabIndex={-1}>Exception evidence</Heading>
      {!allowed || state.kind === "unavailable" ? (
        <Banner role="alert" status="warning" title="Exception evidence unavailable."
          endContent={allowed ? <Button label="Retry" variant="secondary" onClick={retry} /> : undefined} />
      ) : state.kind === "error" ? (
        <Banner role="alert" status="error" title="Could not load exception evidence."
          endContent={<Button label="Retry" variant="secondary" onClick={retry} />} />
      ) : state.kind === "ready" && target ? (
        <>
          <Heading level={3}>{state.receipt.evidence.title}</Heading>
          <HistoricalSnapshotPanel snapshot={{ kind: "ready", receipt: state.receipt }} onRetry={retry}
            supplement={<ExceptionGovernance access={access} checkId={target.checkId} digest={target.digest}
              expectedExceptionId={target.exceptionId} initial={state.exception} historical revalidateSession={revalidateSession}
              onCheckUnavailable={unavailable} reloadEvidence={retry} />} />
        </>
      ) : <Spinner label="Loading exception evidence" />}
    </VStack>
  );
}
