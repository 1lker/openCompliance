import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { useAssessmentCacheSync } from "./queries";
import { createAssessment, type Assessment } from "./transport";
import { useAssessmentWrite } from "./useAssessmentWrite";

/** New assessment (DESIGN.md pattern 2: a form of one field opens in a `FormDialog`): one title, and version 1 opens. */
export function NewAssessmentDialog({ access, isOpen, onClose, onCreated, onAccessChange }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onCreated: (assessment: Assessment) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [title, setTitle] = useState("");
  const write = useAssessmentWrite(onAccessChange, () => undefined);
  const sync = useAssessmentCacheSync(access);
  const toast = useActionToast();
  const { reset } = write;

  useEffect(() => {
    if (!isOpen) return;
    setTitle("");
    reset();
  }, [isOpen, reset]);

  const trimmed = trimProgramText(title);
  const missing = !trimmed ? "Enter a title."
    : codePointLength(trimmed) > TITLE_MAX ? `Keep the title to ${TITLE_MAX} characters.`
      : undefined;

  function submit() {
    if (missing) return;
    void write.run(
      (requestId, signal) => createAssessment(access, trimmed, requestId, signal),
      (assessment) => {
        sync.assessmentSaved(assessment);
        toast.done("Assessment created");
        onCreated(assessment);
      },
      "The assessment could not be created. Try again.",
    );
  }

  return (
    <FormDialog
      title="New assessment"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Create assessment"
      isSubmitting={write.busy}
      isDirty={title !== ""}
      error={write.error || undefined}
      disabledReason={missing}
      isSubmitDisabled={Boolean(missing)}
    >
      <TextInput
        label="Title"
        value={title}
        onChange={(value) => { reset(); setTitle(value); }}
        isDisabled={write.busy}
        isRequired
      />
    </FormDialog>
  );
}
