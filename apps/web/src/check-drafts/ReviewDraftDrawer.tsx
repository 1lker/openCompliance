import { Button } from "@astryxdesign/core/Button";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useState } from "react";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CitationWarning, DraftSources } from "./DraftSources";
import type { CheckDraft, DraftDecision } from "./transport";
import type { DraftFailure } from "./useCheckDraft";

const FAILURE_TEXT: Record<DraftFailure, string> = {
  unavailable: "The decision could not be saved. Try again.",
  timed_out: "The decision could not be saved. Try again.",
  changed: "The draft or the check changed since you opened it. Close the drawer to see the current draft.",
  unverified: "Approval needs every citation to match a source of this check.",
  failed: "The decision could not be saved. Try again.",
};

export function ReviewDraftDrawer({
  draft,
  isOpen,
  busy,
  failure,
  onDecide,
  onClose,
}: {
  draft: CheckDraft;
  isOpen: boolean;
  busy: DraftDecision | "generate" | null;
  failure: DraftFailure | null;
  onDecide: (decision: DraftDecision, text?: string) => void;
  onClose: () => void;
}) {
  const [text, setText] = useState(draft.text);
  useEffect(() => {
    if (isOpen) setText(draft.text);
  }, [isOpen, draft.text]);

  const trimmed = text.trim();
  const changed = trimmed !== draft.text;
  const cited = draft.citationState === "cited";
  const working = busy !== null;
  const missing = !trimmed ? "Enter the request text." : !cited ? "Approval needs every citation to match a source." : "";
  const close = () => {
    if (!working) onClose();
  };

  return (
    <FormDrawer isOpen={isOpen} title="Review follow-up request" size="wide"
      onClose={close} onSubmit={() => onDecide("approve", changed ? trimmed : undefined)} submitLabel="Approve"
      isSubmitting={busy === "approve"} isSecondarySubmitting={busy === "edit" || busy === "dismiss"}
      isDirty={text !== draft.text} isSubmitDisabled={working} disabledReason={missing || undefined}
      error={failure ? FAILURE_TEXT[failure] : undefined}
      secondaryActions={(
        <>
          <Button label="Save changes" variant="secondary" isDisabled={!changed || !trimmed || working} isLoading={busy === "edit"}
            onClick={() => onDecide("edit", trimmed)} />
          <Button label="Dismiss" variant="secondary" isDisabled={working} isLoading={busy === "dismiss"}
            onClick={() => onDecide("dismiss")} />
        </>
      )}>
      <FormSection title="Follow-up request" description="The check result and the auditor's review do not change.">
        <TextArea label="Request" value={text} onChange={setText} rows={6} isDisabled={working}
          description="The text the evidence owner receives. Saving keeps every earlier version." />
        <CitationWarning draft={draft} />
        <DraftSources draft={draft} />
      </FormSection>
    </FormDrawer>
  );
}
