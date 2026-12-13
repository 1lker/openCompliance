import { Banner } from "@astryxdesign/core/Banner";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import ControlEvidenceSubmission from "./ControlEvidenceSubmission";
import { awaitsSubmission, readEvidenceRequest, submissionIds, submitEvidenceRequest, type EvidenceChoice, type EvidenceRequest,
  type SubmissionIds } from "./evidenceRequestTransport";

type Loaded = { kind: "loading" | "error" | "unavailable" } | { kind: "ready"; request: EvidenceRequest };

/** Submission messages for the refusals an assignee can fix in the drawer. */
export function submissionFailure(code: string | undefined) {
  switch (code) {
    case "evidence_date_after_upload": return "The evidence date and the end of its period can't be later than today.";
    case "evidence_date_outside_period": return "The evidence date must fall within the period the evidence covers.";
    case "request_id_reused": return "This request conflicts with a saved operation. Review the details before retrying.";
    default: return "Could not submit evidence. Try again.";
  }
}

/**
 * The submit drawer opened from a queue: it reads the request the item names, which an assignee of any role may open, and
 * hands the submission back so the queue can refresh.
 */
export default function RequestSubmissionDrawer({ access, controlId, requestId, onClose, onSubmitted, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  requestId: string;
  onClose: () => void;
  onSubmitted: (message: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const [loaded, setLoaded] = useState<Loaded>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controller = useRef<AbortController | null>(null);
  const ids = useRef<SubmissionIds | undefined>(undefined);

  const load = useCallback(() => {
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setLoaded({ kind: "loading" });
    readEvidenceRequest(access, controlId, requestId, withRequestTimeout(current.signal)).then((request) => {
      if (!current.signal.aborted) setLoaded(awaitsSubmission(request) ? { kind: "ready", request } : { kind: "unavailable" });
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && failure.status === 401) onAccessError(failure);
      else setLoaded({ kind: "error" });
    });
  }, [access, controlId, requestId, onAccessError]);

  useEffect(() => {
    load();
    return () => controller.current?.abort();
  }, [load]);

  function submit(request: EvidenceRequest, choice: EvidenceChoice) {
    if (busy) return;
    const next = submissionIds(ids.current, request, choice);
    ids.current = next;
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    submitEvidenceRequest(access, request, choice, next, current.signal).then(() => {
      ids.current = undefined;
      onSubmitted("Evidence submitted.");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") ids.current = undefined;
      if (failure instanceof ApiError && failure.status === 401) onAccessError(failure);
      else if (code === "evidence_request_already_submitted" || code === "evidence_request_covered" || (failure instanceof ApiError && failure.status === 404)) {
        setLoaded({ kind: "unavailable" });
      } else setError(submissionFailure(code));
    }).finally(() => {
      if (!current.signal.aborted) setBusy(false);
    });
  }

  if (loaded.kind === "ready") {
    return (
      <ControlEvidenceSubmission access={access} request={loaded.request} busy={busy} error={error} onCancel={onClose}
        onConfirm={(choice) => submit(loaded.request, choice)} onScopeError={onAccessError} />
    );
  }
  return (
    <FormDrawer title="Submit evidence" size="wide" onClose={onClose} isSubmitting={false} isDirty={false}>
      {loaded.kind === "loading" && <RegionSkeleton label="Loading evidence request" rows={3} />}
      {loaded.kind === "unavailable" && <Banner status="warning" role="alert" title="This request no longer waits for your evidence." />}
      {loaded.kind === "error" && (
        <PageFailure
          kind="load"
          title="Could not load the evidence request."
          onRetry={load}
        />
      )}
    </FormDrawer>
  );
}
