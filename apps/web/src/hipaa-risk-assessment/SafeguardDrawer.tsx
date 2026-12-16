import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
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
import { requirementText, safeguardText, SafeguardStatusText } from "./labels";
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
  const { t } = useTranslation("privacy");
  return (
    <InfoDrawer
      title={safeguardText(safeguard, "name")}
      subtitle={<RequirementLine safeguard={safeguard} />}
      size="default"
      isOpen
      onClose={onClose}
    >
      <PeekBlock title={t("hipaa.answer")}>
        <Facts
          placement="stack"
          items={[
            { label: t("hipaa.answer"), value: <SafeguardStatusText status={answer?.status ?? null} /> },
            { label: t("hipaa.note"), value: answer?.note ? <WrittenText>{answer.note}</WrittenText> : null },
            { label: t("hipaa.answered"), value: answer ? <LastAnswer answer={answer} /> : null },
            ...(safeguard.specification ? [{ label: t("hipaa.standard"), value: safeguardText(safeguard, "standard") }] : []),
          ]}
        />
      </PeekBlock>
      <PeekBlock title={t("hipaa.safeguard")}>
        <Text color="secondary">{safeguardText(safeguard, "summary")}</Text>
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
  const { t } = useTranslation("privacy");
  const [status, setStatus] = useState<SafeguardStatus | null>(answer?.status ?? null);
  const [note, setNote] = useState(answer?.note ?? "");
  const write = useAssessmentWrite(onAccessChange, onStale);
  const sync = useAssessmentCacheSync(access);
  const toast = useActionToast();

  const trimmedNote = note.trim();
  const missing = status === null ? t("hipaa.chooseAnswer")
    : codePointLength(trimmedNote) > TEXT_MAX ? t("hipaa.noteLength", { limit: formatNumber(TEXT_MAX) })
      : undefined;
  const isDirty = status !== (answer?.status ?? null) || note !== (answer?.note ?? "");

  function submit() {
    if (status === null || missing) return;
    void write.run(
      (_requestId, signal) => answerSafeguard(access, assessment.id, safeguard.id, { status, note: trimmedNote }, signal),
      (saved) => {
        sync.answerSaved(assessment, saved);
        toast.done(t("hipaa.answerSaved"));
        onClose();
      },
      "hipaa.saveAnswerFailed",
    );
  }

  return (
    <FormDrawer
      title={safeguardText(safeguard, "name")}
      subtitle={<RequirementLine safeguard={safeguard} />}
      onClose={onClose}
      onSubmit={submit}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("hipaa.saveAnswer")}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      disabledReason={missing}
      isSubmitDisabled={Boolean(missing)}
    >
      <Text color="secondary">{safeguardText(safeguard, "summary")}</Text>
      <RadioList
        label={t("hipaa.answer")}
        value={status ?? ""}
        onChange={(value) => {
          write.clearError();
          const next = SAFEGUARD_STATUSES.find((candidate) => candidate === value);
          if (next) setStatus(next);
        }}
        isDisabled={write.busy}
      >
        {SAFEGUARD_STATUSES.map((value) => (
          <RadioListItem key={value} value={value} label={t(`hipaa.status.${value}`)} />
        ))}
      </RadioList>
      <TextArea
        label={t("hipaa.note")}
        isOptional
        rows={3}
        value={note}
        onChange={(value) => { write.clearError(); setNote(value); }}
        isDisabled={write.busy}
      />
      {answer && <Facts placement="stack" items={[{ label: t("hipaa.lastAnswered"), value: <LastAnswer answer={answer} /> }]} />}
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
