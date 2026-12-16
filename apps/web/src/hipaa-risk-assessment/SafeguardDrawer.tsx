import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts, InlineFacts, RequirementCode } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { requirementText, safeguardName, safeguardStatusLabels, SafeguardStatusText } from "./labels";
import { useAssessmentCacheSync } from "./queries";
import {
  answerSafeguard,
  SAFEGUARD_STATUSES,
  type Assessment,
  type Safeguard,
  type SafeguardAnswer,
  type SafeguardStatus,
} from "./transport";
import { useAssessmentWrite } from "./useAssessmentWrite";

/** Whether the rule requires the safeguard and its reference: the drawer's subtitle, the line under its title. */
function RequirementLine({ safeguard }: { safeguard: Safeguard }) {
  return <InlineFacts items={[requirementText(safeguard), <RequirementCode>{safeguard.id}</RequirementCode>]} />;
}

function LastAnswer({ answer }: { answer: SafeguardAnswer }) {
  return <Person person={answer.answeredBy} secondary={<DateText value={answer.answeredAt} withTime />} inline size="supporting" />;
}

/** A completed version's answer, read only (DESIGN.md 1.6: an `InfoDrawer` for what cannot change). */
function SafeguardPeek({ safeguard, answer, onClose }: {
  safeguard: Safeguard;
  answer: SafeguardAnswer | undefined;
  onClose: () => void;
}) {
  return (
    <InfoDrawer
      title={safeguardName(safeguard)}
      subtitle={<RequirementLine safeguard={safeguard} />}
      size="default"
      isOpen
      onClose={onClose}
    >
      <PeekBlock title="Answer">
        <Facts
          placement="stack"
          items={[
            { label: "Answer", value: <SafeguardStatusText status={answer?.status ?? null} /> },
            { label: "Note", value: answer?.note ? <WrittenText>{answer.note}</WrittenText> : null },
            { label: "Answered", value: answer ? <LastAnswer answer={answer} /> : null },
            ...(safeguard.specification ? [{ label: "Standard", value: safeguard.standard }] : []),
          ]}
        />
      </PeekBlock>
      <PeekBlock title="Safeguard">
        <Text color="secondary">{safeguard.summary}</Text>
      </PeekBlock>
    </InfoDrawer>
  );
}

/** One safeguard's answer in the open version (DESIGN.md pattern 2, an edit form in a `FormDrawer`). */
function SafeguardForm({ access, assessment, safeguard, answer, onClose, onAccessChange, onStale }: {
  access: WorkspaceAccess;
  assessment: Assessment;
  safeguard: Safeguard;
  answer: SafeguardAnswer | undefined;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
  onStale: () => void;
}) {
  const [status, setStatus] = useState<SafeguardStatus | null>(answer?.status ?? null);
  const [note, setNote] = useState(answer?.note ?? "");
  const write = useAssessmentWrite(onAccessChange, onStale);
  const sync = useAssessmentCacheSync(access);
  const toast = useActionToast();

  const trimmedNote = note.trim();
  const missing = status === null ? "Choose an answer."
    : codePointLength(trimmedNote) > TEXT_MAX ? `Keep the note to ${TEXT_MAX.toLocaleString("en")} characters.`
      : undefined;
  const isDirty = status !== (answer?.status ?? null) || note !== (answer?.note ?? "");

  function submit() {
    if (status === null || missing) return;
    void write.run(
      (_requestId, signal) => answerSafeguard(access, assessment.id, safeguard.id, { status, note: trimmedNote }, signal),
      (saved) => {
        sync.answerSaved(assessment, saved);
        toast.done("Answer saved");
        onClose();
      },
      "The answer could not be saved. Try again.",
    );
  }

  return (
    <FormDrawer
      title={safeguardName(safeguard)}
      subtitle={<RequirementLine safeguard={safeguard} />}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Save answer"
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      disabledReason={missing}
      isSubmitDisabled={Boolean(missing)}
    >
      <Text color="secondary">{safeguard.summary}</Text>
      <RadioList
        label="Answer"
        value={status ?? ""}
        onChange={(value) => {
          write.clearError();
          const next = SAFEGUARD_STATUSES.find((candidate) => candidate === value);
          if (next) setStatus(next);
        }}
        isDisabled={write.busy}
      >
        {SAFEGUARD_STATUSES.map((value) => (
          <RadioListItem key={value} value={value} label={safeguardStatusLabels[value]} />
        ))}
      </RadioList>
      <TextArea
        label="Note"
        isOptional
        rows={3}
        value={note}
        onChange={(value) => { write.clearError(); setNote(value); }}
        isDisabled={write.busy}
      />
      {answer && <Facts placement="stack" items={[{ label: "Last answered", value: <LastAnswer answer={answer} /> }]} />}
    </FormDrawer>
  );
}

/** The drawer a safeguard row opens: its answer to change while the version is open, read only once it is completed. */
export function SafeguardDrawer(props: {
  access: WorkspaceAccess;
  assessment: Assessment;
  safeguard: Safeguard;
  answer: SafeguardAnswer | undefined;
  isEditable: boolean;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
  onStale: () => void;
}) {
  return props.isEditable
    ? <SafeguardForm {...props} />
    : <SafeguardPeek safeguard={props.safeguard} answer={props.answer} onClose={props.onClose} />;
}
