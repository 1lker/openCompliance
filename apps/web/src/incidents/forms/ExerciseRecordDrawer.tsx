import { NumberInput } from "@astryxdesign/core/NumberInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../../api";
import { formatCount } from "../../i18n/incidents-actions-registers";
import {
  DateTimeField,
  emptyDateTimeDraft,
  isoToDraft,
  parseUtcDateTime,
  sameDateTimeDraft,
  type UtcDateTimeDraft,
} from "../../ui/DateTimeField";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { FormRow } from "../../ui/layout";
import { FormSection } from "../../ui/forms/FormSection";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { EXERCISE_TYPE_LABELS } from "../exercise";
import { useIncidentCacheSync } from "../queries";
import { saveIncidentExercise } from "../transport";
import { EXERCISE_TYPES, type ExerciseType, type IncidentDetail, type RecoveryResult } from "../types";
import {
  focusFirstInvalid,
  isValidIncidentText,
  isValidOptionalText,
  MAX_LINKED_SELECTIONS,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  trimText,
  useIncidentWrite,
} from "./formHelpers";

/** The longest restore verification output the server keeps, in characters. */
const MAX_OUTPUT_CHARS = 20_000;
/** Ten years in minutes: the largest target or result the server takes. */
const MAX_MINUTES = 5_256_000;

type ExerciseField =
  | "scenario" | "participants" | "rtoReason" | "rpoReason" | "restoredSummary" | "restoreVerificationOutput";

type ResultDraft = { target?: number; measured?: number; reason: string };

type Draft = {
  exerciseType: ExerciseType;
  scenario: string;
  participants: string;
  startedAt: UtcDateTimeDraft;
  endedAt: UtcDateTimeDraft;
  rto: ResultDraft;
  rpo: ResultDraft;
  restoredSummary: string;
  restoreVerificationOutput: string;
};

function resultDraft(result: RecoveryResult | undefined): ResultDraft {
  return {
    target: result?.targetMinutes ?? undefined,
    measured: result?.measuredMinutes ?? undefined,
    reason: result?.notMeasuredReason ?? "",
  };
}

function initialDraft(incident: IncidentDetail): Draft {
  const record = incident.exercise;
  return {
    exerciseType: record?.exerciseType ?? "tabletop",
    scenario: record?.scenario ?? "",
    participants: record?.participants.join("\n") ?? "",
    // A new record starts when the exercise was recorded as detected, which the form above it calls its start.
    startedAt: isoToDraft(record?.startedAt ?? incident.detectedAt),
    endedAt: record?.endedAt ? isoToDraft(record.endedAt) : emptyDateTimeDraft(),
    rto: resultDraft(record?.recoveryTime),
    rpo: resultDraft(record?.recoveryPoint),
    restoredSummary: record?.restoredSummary ?? "",
    restoreVerificationOutput: record?.restoreVerificationOutput ?? "",
  };
}

function participantNames(raw: string): string[] {
  const names: string[] = [];
  for (const line of raw.split("\n")) {
    const name = trimText(line);
    if (name && !names.includes(name)) names.push(name);
  }
  return names;
}

function sameResult(left: ResultDraft, right: ResultDraft): boolean {
  return left.target === right.target && left.measured === right.measured && left.reason === right.reason;
}

/**
 * The exercise record of an incident marked as an exercise: what was exercised and who took part, the recovery
 * targets from the continuity plan with what the exercise measured, and the restore proof. Saving it adds an entry to
 * the timeline, so the figures of every save stay on record.
 */
export function ExerciseRecordDrawer({ access, isOpen, incident, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  incident: IncidentDetail;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const opened = useMemo(() => initialDraft(incident), [incident]);
  const [draft, setDraft] = useState<Draft>(opened);
  const [problem, setProblem] = useState<FieldProblem<ExerciseField> | null>(null);
  const [dateProblem, setDateProblem] = useState<{
    field: "startedAt" | "endedAt";
    part: "date" | "time";
    message: string;
  } | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);
  const isNew = incident.exercise === null;

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const isDirty = draft.exerciseType !== opened.exerciseType
    || draft.scenario !== opened.scenario
    || draft.participants !== opened.participants
    || !sameDateTimeDraft(draft.startedAt, opened.startedAt)
    || !sameDateTimeDraft(draft.endedAt, opened.endedAt)
    || !sameResult(draft.rto, opened.rto)
    || !sameResult(draft.rpo, opened.rpo)
    || draft.restoredSummary !== opened.restoredSummary
    || draft.restoreVerificationOutput !== opened.restoreVerificationOutput;

  function patch(next: Partial<Draft>, field?: ExerciseField) {
    setDraft((current) => ({ ...current, ...next }));
    if (field && problem?.field === field) setProblem(null);
    write.clearError();
  }

  function textProblem(
    field: ExerciseField,
    value: string,
    limit: number,
    required: boolean,
  ): FieldProblem<ExerciseField> | null {
    const valid = required ? isValidIncidentText(value, limit) : isValidOptionalText(value, limit);
    if (valid) return null;
    return {
      field,
      message: required && !value.trim()
        ? t("enterTheExerciseScenario")
        : t("useUpToCharacters", { limit: formatCount(limit) }),
    };
  }

  function resultProblem(field: "rtoReason" | "rpoReason", result: ResultDraft): FieldProblem<ExerciseField> | null {
    if (result.measured !== undefined && result.reason.trim()) {
      return { field, message: t("enterAMeasuredResultOrAReason") };
    }
    return textProblem(field, result.reason, MAX_TEXT_CHARS, false);
  }

  function participantsProblem(): FieldProblem<ExerciseField> | null {
    const names = participantNames(draft.participants);
    if (names.length > MAX_LINKED_SELECTIONS) {
      return { field: "participants", message: t("listAtMostParticipants", { limit: formatCount(MAX_LINKED_SELECTIONS) }) };
    }
    return names.every((name) => isValidIncidentText(name, MAX_TITLE_CHARS))
      ? null
      : { field: "participants", message: t("keepEachParticipantUnderCharacters", { limit: formatCount(MAX_TITLE_CHARS) }) };
  }

  function submit() {
    if (write.busy) return;
    const started = parseUtcDateTime(draft.startedAt, t("exerciseStart"), true);
    const ended = parseUtcDateTime(draft.endedAt, t("exerciseEnd"), false);
    let nextDateProblem: typeof dateProblem = null;
    if (started.kind === "invalid") {
      nextDateProblem = { field: "startedAt", part: started.part, message: started.message };
    } else if (ended.kind === "invalid") {
      nextDateProblem = { field: "endedAt", part: ended.part, message: ended.message };
    } else if (started.kind === "valid" && ended.kind === "valid" && ended.iso < started.iso) {
      nextDateProblem = { field: "endedAt", part: "date", message: t("theExerciseCannotEndBeforeItStarts") };
    }
    const firstProblem = textProblem("scenario", draft.scenario, MAX_TEXT_CHARS, true)
      ?? participantsProblem()
      ?? resultProblem("rtoReason", draft.rto)
      ?? resultProblem("rpoReason", draft.rpo)
      ?? textProblem("restoredSummary", draft.restoredSummary, MAX_TEXT_CHARS, false)
      ?? textProblem("restoreVerificationOutput", draft.restoreVerificationOutput, MAX_OUTPUT_CHARS, false);
    setProblem(firstProblem);
    setDateProblem(nextDateProblem);
    if (firstProblem || nextDateProblem || started.kind !== "valid") {
      setFocusCount((count) => count + 1);
      return;
    }

    void write.run(
      (requestId, signal) => saveIncidentExercise(
        access,
        incident.id,
        requestId,
        {
          exerciseType: draft.exerciseType,
          scenario: trimText(draft.scenario),
          participants: participantNames(draft.participants),
          startedAt: started.iso,
          endedAt: ended.kind === "valid" ? ended.iso : null,
          rtoTargetMinutes: draft.rto.target ?? null,
          rtoMeasuredMinutes: draft.rto.measured ?? null,
          rtoNotMeasuredReason: trimText(draft.rto.reason) || null,
          rpoTargetMinutes: draft.rpo.target ?? null,
          rpoMeasuredMinutes: draft.rpo.measured ?? null,
          rpoNotMeasuredReason: trimText(draft.rpo.reason) || null,
          restoredSummary: trimText(draft.restoredSummary) || null,
          restoreVerificationOutput: draft.restoreVerificationOutput.trim() || null,
        },
        signal,
      ),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(response.incident, isNew ? t("exerciseRecordAdded") : t("exerciseRecordSaved"));
      },
      t("theExerciseRecordCouldNotBeSaved"),
    );
  }

  const resultFields = (key: "rto" | "rpo", reasonField: "rtoReason" | "rpoReason") => {
    const result = draft[key];
    const set = (next: Partial<ResultDraft>) => patch({ [key]: { ...result, ...next } }, reasonField);
    return (
      <>
        <FormRow>
          <NumberInput
            label={t("targetLabel")}
            units={t("minutes")}
            value={result.target}
            min={0}
            max={MAX_MINUTES}
            isIntegerOnly
            isOptional
            hasClear
            isDisabled={write.busy}
            onChange={(value) => set({ target: value ?? undefined })}
          />
          <NumberInput
            label={t("measured")}
            units={t("minutes")}
            value={result.measured}
            min={0}
            max={MAX_MINUTES}
            isIntegerOnly
            isOptional
            hasClear
            isDisabled={write.busy}
            onChange={(value) => set({ measured: value ?? undefined })}
          />
        </FormRow>
        <TextArea
          label={t("reasonNotMeasured")}
          labelTooltip={t("neededToCloseWhenATargetHasNoResult")}
          value={result.reason}
          onChange={(value) => set({ reason: value })}
          rows={2}
          maxLength={MAX_TEXT_CHARS}
          isOptional
          isDisabled={write.busy}
          status={fieldStatus(problem, reasonField)}
        />
      </>
    );
  };

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={isNew ? t("addExerciseRecord") : t("editExerciseRecord")}
      subtitle={`${incident.reference} · ${incident.title}`}
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={isNew ? t("addExerciseRecord") : t("saveExerciseRecord")}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      formRef={formRef}
    >
      <FormSection title={t("exercise")}>
        <Selector
          label={t("exerciseTypeLabel")}
          options={EXERCISE_TYPES.map((value) => ({ value, label: EXERCISE_TYPE_LABELS[value] }))}
          value={draft.exerciseType}
          onChange={(value) => {
            const next = EXERCISE_TYPES.find((type) => type === value);
            if (next) patch({ exerciseType: next });
          }}
          isDisabled={write.busy}
        />
        <TextArea
          label={t("scenario")}
          labelTooltip={t("whatFailsAndWhatTheTeamMustRecover")}
          value={draft.scenario}
          onChange={(value) => patch({ scenario: value }, "scenario")}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isDisabled={write.busy}
          status={fieldStatus(problem, "scenario")}
        />
        <TextArea
          label={t("participants")}
          labelTooltip={t("oneNameOrRolePerLine")}
          value={draft.participants}
          onChange={(value) => patch({ participants: value }, "participants")}
          rows={3}
          isOptional
          isDisabled={write.busy}
          status={fieldStatus(problem, "participants")}
        />
        <DateTimeField
          label={t("exerciseStart")}
          value={draft.startedAt}
          onChange={(value) => { patch({ startedAt: value }); setDateProblem(null); }}
          isDisabled={write.busy}
          error={dateProblem?.field === "startedAt" ? dateProblem : null}
        />
        <DateTimeField
          label={t("exerciseEnd")}
          value={draft.endedAt}
          onChange={(value) => { patch({ endedAt: value }); setDateProblem(null); }}
          isOptional
          isDisabled={write.busy}
          error={dateProblem?.field === "endedAt" ? dateProblem : null}
        />
      </FormSection>

      <FormSection title={t("recoveryTimeRto")} description={t("howLongRecoveryMayTakeFromTheContinuityPlan")}>
        {resultFields("rto", "rtoReason")}
      </FormSection>

      <FormSection title={t("recoveryPointRpo")} description={t("howMuchDataMayBeLostFromTheContinuityPlan")}>
        {resultFields("rpo", "rpoReason")}
      </FormSection>

      <FormSection title={t("restoreProof")} description={t("attachLogsAndScreenshotsAsLinkedDocuments")}>
        <TextArea
          label={t("whatWasRestored")}
          value={draft.restoredSummary}
          onChange={(value) => patch({ restoredSummary: value }, "restoredSummary")}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isOptional
          isDisabled={write.busy}
          status={fieldStatus(problem, "restoredSummary")}
        />
        <TextArea
          label={t("restoreVerificationOutput")}
          labelTooltip={t("pasteTheOutputOfVerifyRecovery")}
          value={draft.restoreVerificationOutput}
          onChange={(value) => patch({ restoreVerificationOutput: value }, "restoreVerificationOutput")}
          rows={6}
          maxLength={MAX_OUTPUT_CHARS}
          isOptional
          isDisabled={write.busy}
          status={fieldStatus(problem, "restoreVerificationOutput")}
        />
      </FormSection>
    </FormDrawer>
  );
}
