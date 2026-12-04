import { Button } from "@astryxdesign/core/Button";
import { useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { useActionToast } from "../ui/feedback";
import { exportStatement } from "./statementExport";
import type { Statement, StatementEntry } from "./transport";

export default function StatementExportAction({ access, statement, entries, onAccessError }: {
  access: WorkspaceAccess; statement: Statement; entries: readonly StatementEntry[]; onAccessError: (failure: unknown) => void;
}) {
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const active = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => active.current?.abort(), [access, statement.id]);

  async function download() {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const signal = bounded(controller.signal);
    setBusy(true);
    try {
      const { blob, filename } = await exportStatement(access, statement, entries, signal);
      signal.throwIfAborted();
      const url = URL.createObjectURL(blob);
      try {
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        link.click();
        toast.done("Download started.");
      } finally {
        window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ControlScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))) {
        onAccessError(failure);
      } else {
        toast.failed("Could not export the statement.", { retry: () => void download() });
      }
    } finally {
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <Button label="Export statement" variant="secondary" isLoading={busy} isDisabled={busy}
      onClick={() => void download()} />
  );
}
