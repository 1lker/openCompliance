import { Selector } from "@astryxdesign/core/Selector";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { PageFailure } from "../ui/layout";
import { drainOlderControlChoices } from "./controlChoices";
import type { Control } from "./transport";

/**
 * Compact optional revision picker for controls with more than one revision. Automatically loads
 * earlier revisions so operators can pin a historical revision without multi-step load buttons.
 */
export default function OlderControlRevisions({
  id,
  access,
  control,
  selected,
  onSelect,
  onAccessError,
  disabled,
}: {
  id: string;
  access: WorkspaceAccess;
  control: Control;
  selected: Control;
  onSelect: (control: Control) => void;
  onAccessError: (failure: unknown) => void;
  disabled: boolean;
}) {
  const [older, setOlder] = useState<Control[]>([]);
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");
  const [attempt, setAttempt] = useState(0);
  const onAccessErrorRef = useRef(onAccessError);
  onAccessErrorRef.current = onAccessError;

  useEffect(() => {
    const controller = new AbortController();
    setStatus("loading");
    setOlder([]);
    void drainOlderControlChoices(access, control, controller.signal).then(
      (revisions) => {
        if (controller.signal.aborted) return;
        setOlder(revisions);
        setStatus("ready");
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        onAccessErrorRef.current(failure);
        setStatus("error");
      },
    );
    return () => controller.abort();
  }, [access, control, attempt]);

  const choices = [control, ...older];

  if (status === "error") {
    return (
      <PageFailure
        kind="load"
        title="Could not load earlier revisions."
        onRetry={() => setAttempt((count) => count + 1)}
      />
    );
  }

  return (
    <Selector
      id={id}
      label="Revision"
      isOptional
      options={choices.map(({ revision }) => ({
        value: String(revision),
        label: revision === control.revision ? `Revision ${revision} (current)` : `Revision ${revision}`,
      }))}
      value={String(selected.revision)}
      placeholder={status === "loading" ? "Loading revisions" : undefined}
      onChange={(value) => {
        const match = choices.find(({ revision }) => String(revision) === value);
        if (match) onSelect(match);
      }}
      isDisabled={disabled || status === "loading"}
    />
  );
}
