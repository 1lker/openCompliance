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
import {
  hasSavedChanges, mergeSavedChanges, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts, InlineFacts, RequirementCode } from "../ui/layout";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { requirementText, safeguardText, SafeguardStatusText } from "./labels";
import { useAssessmentCacheSync } from "./queries";
import {
  answerSafeguard,
  readAssessment,
  SAFEGUARD_STATUSES,
  type Assessment,
  type Safeguard,
  type SafeguardAnswer,
  type SafeguardStatus,
} from "./transport";
import { useAssessmentWrite } from "./useAssessmentWrite";
import { useMissingInput } from "../ui/forms/useMissingInput";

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

type AnswerDraft = { status: SafeguardStatus | null; note: string };

const ANSWER_FIELDS = ["status", "note"] as const satisfies readonly (keyof AnswerDraft)[];

function answerDraft(answer: SafeguardAnswer | undefined): AnswerDraft {
  return { status: answer?.status ?? null, note: answer?.note ?? "" };
}

/** One safeguard's answer in the open version (DESIGN.md pattern 2, an edit form in a `FormDrawer`). */
function SafeguardForm({ access, assessment, safeguard, answer: current, onClose, onAccessChange, onStale }: {
  access: WorkspaceAccess;
  assessment: Assessment;
  safeguard: Safeguard;
  answer: SafeguardAnswer | undefined;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
  onStale: () => void;
}) {
  const { t } = useTranslation("privacy");
  // The answer as the form opened it, not as a background refresh has it: a save must not replace a newer one unseen.
  const [answer, setAnswer] = useState(current);
  const [draft, setDraft] = useState<AnswerDraft>(() => answerDraft(answer));
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const write = useAssessmentWrite(onAccessChange, onStale);
  const sync = useAssessmentCacheSync(access);
  const toast = useActionToast();

  const opened = answerDraft(answer);
  const { status, note } = draft;
  const trimmedNote = note.trim();
  const isDirty = hasSavedChanges(opened, draft, ANSWER_FIELDS);

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: SafeguardAnswer | undefined) {
    const fields: SavedField<AnswerDraft>[] = [
      { key: "status", label: t("hipaa.answer"), show: (values) => <SafeguardStatusText status={values.status} /> },
      { key: "note", label: t("hipaa.note"), show: (values) => values.note || t("processing.notSet") },
    ];
    const merged = mergeSavedChanges(opened, answerDraft(saved), draft, fields);
    setAnswer(saved);
    setDraft(merged.draft);
    setSavedChanges(merged.changes);
  }

  function submit() {
    if (status === null) return;
    setSavedChanges([]);
    const entered = { status, note: trimmedNote };
    void write.run(
      (_requestId, signal) => saveOverRead({
        opened: answer,
        save: (read) => answerSafeguard(access, assessment.id, safeguard.id, read, entered, signal),
        reload: async () => (await readAssessment(access, assessment.id, null, signal))
          .safeguards.find(({ safeguardId }) => safeguardId === safeguard.id),
        // An answer that already says what was entered is no change to show, such as this save when its reply was lost.
        changesForm: (saved) => hasSavedChanges(opened, answerDraft(saved), ANSWER_FIELDS)
          && hasSavedChanges(entered, answerDraft(saved), ANSWER_FIELDS),
      }),
      (saved) => {
        sync.answerSaved(assessment, saved);
        toast.done(t("hipaa.answerSaved"));
        onClose();
      },
      "hipaa.saveAnswerFailed",
      (saved) => showSavedChanges(saved as SafeguardAnswer | undefined),
    );
  }

  const { showMissing, missingStatus } = useMissingInput(status === null ? ["answer", t("hipaa.chooseAnswer")]
    : codePointLength(trimmedNote) > TEXT_MAX ? ["note", t("hipaa.noteLength", { limit: formatNumber(TEXT_MAX) })] : null);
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
      onMissing={showMissing}
    >
      {savedChanges.length > 0 && (
        <SavedChangesNotice
          changes={savedChanges}
          lastChange={answer ? { by: answer.answeredBy, at: answer.answeredAt } : undefined}
        />
      )}
      <Text color="secondary">{safeguardText(safeguard, "summary")}</Text>
      <RadioList
        label={t("hipaa.answer")} status={missingStatus("answer")}
        value={status ?? ""}
        onChange={(value) => {
          write.clearError();
          const next = SAFEGUARD_STATUSES.find((candidate) => candidate === value);
          if (next) setDraft((values) => ({ ...values, status: next }));
        }}
        isDisabled={write.busy}
      >
        {SAFEGUARD_STATUSES.map((value) => (
          <RadioListItem key={value} value={value} label={t(`hipaa.status.${value}`)} />
        ))}
      </RadioList>
      <TextArea
        label={t("hipaa.note")} status={missingStatus("note")}
        isOptional
        rows={3}
        value={note}
        onChange={(value) => { write.clearError(); setDraft((values) => ({ ...values, note: value })); }}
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
