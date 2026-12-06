import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Spinner } from "@astryxdesign/core/Spinner";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { bounded } from "../program-scope/useScopeRecords";
import ControlEvidenceRequests from "./ControlEvidenceRequests";
import type { FocusedEvidenceRequestTarget } from "./FocusedControl";
import { ControlScopeError, listControlRevisions, type Control } from "./transport";
import { workspaceHref } from "../routes/paths";
import { useRecordTitle } from "../ui/documentTitle";

export default function FocusedEvidenceRequest({ access, focus, onAccessChange }: {
  access: WorkspaceAccess;
  focus: FocusedEvidenceRequestTarget | null;
  onAccessChange: (failure?: ApiError) => void;
}) {
  const [control, setControl] = useState<Control>();
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "unavailable">("loading");
  const [attempt, setAttempt] = useState(0);
  const controlId = focus?.controlId;
  useRecordTitle(status === "ready" ? control?.title : undefined);

  const onAccessError = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
    return true;
  }, [onAccessChange]);

  useLayoutEffect(() => {
    if (!controlId) return;
    const controller = new AbortController();
    const signal = controller.signal;
    setStatus("loading");
    setControl(undefined);
    void listControlRevisions(access, controlId, null, bounded(signal)).then(({ revisions, nextBefore }) => {
      if (signal.aborted) return;
      const latest = revisions[0];
      if (!latest || revisions.length > 30 || revisions.some((revision, index) => index > 0 && revision.revision >= revisions[index - 1]!.revision)
        || (nextBefore !== null && nextBefore !== String(revisions.at(-1)?.revision))) throw new ControlScopeError();
      setControl(latest);
      setStatus("ready");
    }).catch((failure: unknown) => {
      if (signal.aborted) return;
      onAccessError(failure);
      setStatus(failure instanceof ControlScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status)) ? "unavailable" : "error");
    });
    return () => controller.abort();
  }, [access, controlId, attempt, onAccessError]);

  return (
    <VStack gap={4} style={{ overflowWrap: "anywhere" }}>
      <VStack hAlign="start"><Link href={workspaceHref("controls")} hasUnderline>Back to controls</Link></VStack>
      {!focus || status === "unavailable" ? <Banner status="warning" role="alert" title="Evidence request unavailable." />
        : status === "error" ? <Banner status="error" role="alert" title="Could not load the control."
          endContent={<Button label="Retry" onClick={() => setAttempt((current) => current + 1)} />} />
          : control ? <ControlEvidenceRequests access={access} control={control} requestId={focus.requestId} onAccessError={onAccessError} />
            : <Spinner label="Loading control for evidence request" />}
    </VStack>
  );
}
