import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { exportStatement } from "./statementExport";
import type { Statement, StatementEntry } from "./transport";

export default function StatementExportAction({ access, statement, entries, onAccessError }: {
  access: WorkspaceAccess; statement: Statement; entries: readonly StatementEntry[]; onAccessError: (failure: unknown) => void;
}) {
  const [state, setState] = useState<"idle" | "busy" | "error" | "started">("idle");
  const active = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => active.current?.abort(), [access, statement.id]);

  async function download() {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const signal = bounded(controller.signal);
    setState("busy");
    try {
      const { blob, filename } = await exportStatement(access, statement, entries, signal);
      signal.throwIfAborted();
      const url = URL.createObjectURL(blob);
      try {
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        link.click();
        setState("started");
      } finally {
        window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ControlScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))) {
        onAccessError(failure);
      } else {
        setState("error");
      }
    } finally {
      if (active.current === controller) active.current = null;
    }
  }

  return (
    <VStack gap={1} hAlign="start">
      <Button label="Export statement" variant="secondary" isLoading={state === "busy"} isDisabled={state === "busy"}
        onClick={() => void download()} />
      {state === "error" && <Text as="p" type="supporting" role="alert">Could not export the statement. Try again.</Text>}
      {state === "started" && <Text as="p" type="supporting" role="status">Download started.</Text>}
    </VStack>
  );
}
