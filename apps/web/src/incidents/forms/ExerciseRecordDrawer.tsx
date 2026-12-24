import { NumberInput } from "@astryxdesign/core/NumberInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../../api";
import { formatCount } from "../../i18n/incidents-actions-registers";
import { readRegister, type Revision } from "../../governance/api";
import { isAuthError } from "../../shared/apiError";
import { formatMinutes } from "../../shared/duration";
import { RECOVERY_MINUTES_MAX } from "../../shared/limits";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, type SavedChange, type SavedField,
} from "../../shared/savedChanges";
import {
  DateTimeField,
  emptyDateTimeDraft,
  isoToDraft,
  parseUtcDateTime,
  sameDateTimeDraft,
  type UtcDateTimeDraft,
} from "../../ui/DateTimeField";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblem, type FieldProblems } from "../../ui/feedback";
import { FormRow } from "../../ui/layout";
import { FormSection } from "../../ui/forms/FormSection";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { SearchPicker } from "../../ui/pickers/SearchPicker";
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
  saveOverIncident,
  trimText,
  useIncidentWrite,
  withProblems,
} from "./formHelpers";
import { dateValue } from "./savedValues";

/** The longest restore verification output the server keeps, in characters. */
const MAX_OUTPUT_CHARS = 20_000;

type ExerciseField =
  | "scenario" | "participants" | "rtoReason" | "rpoReason" | "restoredSummary" | "restoreVerificationOutput";

type ResultDraft = { target?: number; measured?: number; reason: string };

type Draft = {
  exerciseType: ExerciseType;
  process: { id: string; label: string } | null;
  scenario: string;
  participants: string;
  startedAt: UtcDateTimeDraft;
  endedAt: UtcDateTimeDraft;
  rto: ResultDraft;
  rpo: ResultDraft;
  restoredSummary: string;
  restoreVerificationOutput: string;
};

const RECORD_FIELDS = [
  "exerciseType", "process", "scenario", "participants", "startedAt", "endedAt", "rto", "rpo", "restoredSummary",
  "restoreVerificationOutput",
] as const satisfies readonly (keyof Draft)[];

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
    process: record?.process ? { id: record.process.id, label: record.process.title } : null,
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
export function ExerciseRecordDrawer({ access, isOpen, incident: current, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  incident: IncidentDetail;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const { t: g } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  // The incident as the form opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [incident, setIncident] = useState(current);
  const [opened, setOpened] = useState<Draft>(() => initialDraft(incident));
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [draft, setDraft] = useState<Draft>(opened);
  const [problems, setProblems] = useState<FieldProblems<ExerciseField>>({});
  const [dateProblems, setDateProblems] = useState<Partial<Record<"startedAt" | "endedAt", { part: "date" | "time"; message: string }>>>({});
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);
  const isNew = incident.exercise === null;

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const isDirty = draft.exerciseType !== opened.exerciseType
    || draft.process?.id !== opened.process?.id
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
    if (field) setProblems((current) => clearFieldProblem(current, field));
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

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: IncidentDetail) {
    const text = (value: string) => value || t("notSet");
    const result = ({ target, measured, reason }: ResultDraft) => [
      ...(target === undefined ? [] : [`${t("targetLabel")}: ${formatMinutes(target)}`]),
      ...(measured === undefined ? [] : [`${t("measured")}: ${formatMinutes(measured)}`]),
      ...(reason ? [`${t("reasonNotMeasured")}: ${reason}`] : []),
    ].join(" · ") || t("notSet");
    const fields: SavedField<Draft>[] = [
      { key: "exerciseType", label: t("exerciseTypeLabel"), show: (values) => EXERCISE_TYPE_LABELS[values.exerciseType] },
      { key: "process", label: t("rehearsedProcess"), show: (values) => text(values.process?.label ?? "") },
      { key: "scenario", label: t("scenario"), show: (values) => text(values.scenario) },
      { key: "participants", label: t("participants"), show: (values) => text(participantNames(values.participants).join(", ")) },
      { key: "startedAt", label: t("exerciseStart"), show: (values) => dateValue(values.startedAt) },
      { key: "endedAt", label: t("exerciseEnd"), show: (values) => dateValue(values.endedAt) },
      { key: "rto", label: t("recoveryTimeRto"), show: (values) => result(values.rto) },
      { key: "rpo", label: t("recoveryPointRpo"), show: (values) => result(values.rpo) },
      { key: "restoredSummary", label: t("whatWasRestored"), show: (values) => text(values.restoredSummary) },
      { key: "restoreVerificationOutput", label: t("restoreVerificationOutput"), show: (values) => text(values.restoreVerificationOutput) },
    ];
    const next = initialDraft(saved);
    const merged = mergeSavedChanges(opened, next, draft, fields);
    syncSavedIncident(saved);
    setIncident(saved);
    setOpened(next);
    setDraft(merged.draft);
    setSavedChanges(merged.changes);
  }

  /** The process's own targets are what the exercise is measured against, so they fill in; the person can still change them. */
  function chooseProcess(process: Revision | null) {
    const { recoveryTimeMinutes, recoveryPointMinutes } = process?.details ?? {};
    patch({
      process: process && { id: process.id, label: process.title },
      ...(recoveryTimeMinutes != null && { rto: { ...draft.rto, target: recoveryTimeMinutes } }),
      ...(recoveryPointMinutes != null && { rpo: { ...draft.rpo, target: recoveryPointMinutes } }),
    });
  }

  function submit() {
    if (write.busy) return;
    setSavedChanges([]);
    const started = parseUtcDateTime(draft.startedAt, t("exerciseStart"), true);
    const ended = parseUtcDateTime(draft.endedAt, t("exerciseEnd"), false);
    const nextDateProblems: typeof dateProblems = {};
    if (started.kind === "invalid") nextDateProblems.startedAt = { part: started.part, message: started.message };
    if (ended.kind === "invalid") {
      nextDateProblems.endedAt = { part: ended.part, message: ended.message };
    } else if (started.kind === "valid" && ended.kind === "valid" && ended.iso < started.iso) {
      nextDateProblems.endedAt = { part: "date", message: t("theExerciseCannotEndBeforeItStarts") };
    }
    const nextProblems = withProblems(
      {},
      textProblem("scenario", draft.scenario, MAX_TEXT_CHARS, true),
      participantsProblem(),
      resultProblem("rtoReason", draft.rto),
      resultProblem("rpoReason", draft.rpo),
      textProblem("restoredSummary", draft.restoredSummary, MAX_TEXT_CHARS, false),
      textProblem("restoreVerificationOutput", draft.restoreVerificationOutput, MAX_OUTPUT_CHARS, false),
    );
    setProblems(nextProblems);
    setDateProblems(nextDateProblems);
    if (hasFieldProblems(nextProblems) || nextDateProblems.endedAt || started.kind !== "valid") {
      setFocusCount((count) => count + 1);
      return;
    }

    void write.run(
      (requestId, signal) => saveOverIncident(access, incident, (read) => saveIncidentExercise(
        access,
        read,
        requestId,
        {
          exerciseType: draft.exerciseType,
          ...(draft.process && { processId: draft.process.id }),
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
      ), (saved) => hasSavedChanges(opened, initialDraft(saved), RECORD_FIELDS), signal),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(response.incident, isNew ? t("exerciseRecordAdded") : t("exerciseRecordSaved"));
      },
      t("theExerciseRecordCouldNotBeSaved"),
      (failure) => {
        if (!(failure instanceof RecordChangedError)) return false;
        showSavedChanges(failure.saved);
        return true;
      },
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
            max={RECOVERY_MINUTES_MAX}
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
            max={RECOVERY_MINUTES_MAX}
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
          status={fieldStatus(problems, reasonField)}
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
      {savedChanges.length > 0 && <SavedChangesNotice changes={savedChanges} lastChange={{ by: incident.updatedBy }} />}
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
        <SearchPicker<Revision>
          access={access}
          label={t("rehearsedProcess")}
          labelTooltip={t("rehearsedProcessHelp")}
          isOptional
          isDisabled={write.busy}
          value={draft.process}
          words={{
            placeholder: g("process.pick"), emptyList: g("process.pickEmpty"), noMatch: g("pickNone"),
            moreMatch: g("pickMore"), loadFailed: g("pickFailure"),
          }}
          search={(scope, q, signal) => readRegister(
            scope, "process", new URLSearchParams({ kind: "process", status: "active", ...(q.trim() && { q: q.trim() }) }), signal,
          )}
          toItem={({ id, title }) => ({ id, label: title })}
          onAccessError={(failure) => { if (isAuthError(failure)) onAccessChange(failure); }}
          onChange={chooseProcess}
        />
        <TextArea
          label={t("scenario")}
          labelTooltip={t("whatFailsAndWhatTheTeamMustRecover")}
          value={draft.scenario}
          onChange={(value) => patch({ scenario: value }, "scenario")}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isDisabled={write.busy}
          status={fieldStatus(problems, "scenario")}
        />
        <TextArea
          label={t("participants")}
          labelTooltip={t("oneNameOrRolePerLine")}
          value={draft.participants}
          onChange={(value) => patch({ participants: value }, "participants")}
          rows={3}
          isOptional
          isDisabled={write.busy}
          status={fieldStatus(problems, "participants")}
        />
        <DateTimeField
          label={t("exerciseStart")}
          value={draft.startedAt}
          onChange={(value) => { patch({ startedAt: value }); setDateProblems({}); }}
          isDisabled={write.busy}
          error={dateProblems.startedAt ?? null}
        />
        <DateTimeField
          label={t("exerciseEnd")}
          value={draft.endedAt}
          onChange={(value) => { patch({ endedAt: value }); setDateProblems({}); }}
          isOptional
          isDisabled={write.busy}
          error={dateProblems.endedAt ?? null}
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
          status={fieldStatus(problems, "restoredSummary")}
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
          status={fieldStatus(problems, "restoreVerificationOutput")}
        />
      </FormSection>
    </FormDrawer>
  );
}
