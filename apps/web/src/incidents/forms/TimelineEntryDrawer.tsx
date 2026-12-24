import { formatCount, formatDateTime } from "../../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblem, type FieldProblems } from "../../ui/feedback";
import { REGISTER_PAGE_SIZE } from "../../shared/limits";
import { PageFailure, TightStack } from "../../ui/layout";
import { FormSection } from "../../ui/forms/FormSection";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { Pager } from "../../ui/states";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { CSF_FUNCTION_LABELS, TIMELINE_KIND_LABELS } from "../display";
import { useIncidentCacheSync, useIncidentTimelinePage } from "../queries";
import { appendTimelineEntry } from "../transport";
import {
  CSF_FUNCTIONS,
  type CsfFunction,
  type IncidentDetail,
  type IncidentTimelineEntry,
  type TimelineEntryKind,
} from "../types";
import {
  defaultCsfFunctionForTimelineKind,
  focusFirstInvalid,
  isValidIncidentText,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  trimText,
  useIncidentWrite,
  withProblems,
} from "./formHelpers";
import {
  emptyDateTimeDraft,
  parseUtcDateTime,
  sameDateTimeDraft,
  DateTimeField,
  type UtcDateTimeDraft,
} from "../../ui/DateTimeField";
import { timelineText } from "../timelineText";

type CorrectionCandidate = Pick<IncidentTimelineEntry, "id" | "summary" | "occurredAt">;

export interface TimelineEntryDrawerProps {
  access: WorkspaceAccess;
  isOpen: boolean;
  incident: Pick<IncidentDetail, "id" | "reference" | "title" | "state"> & {
    timelineNextBefore?: string | null;
  };
  entries?: readonly CorrectionCandidate[];
  onClose: () => void;
  onSaved: (entry: IncidentTimelineEntry, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

type TimelineField = "summary" | "body";

const MANUAL_TIMELINE_KINDS: readonly TimelineEntryKind[] = [
  "detection",
  "triage",
  "investigation",
  "containment",
  "breach_assessment",
  "notification",
  "eradication",
  "recovery",
  "communication",
  "correction",
  "note",
];

const kindOptions = MANUAL_TIMELINE_KINDS.map((value) => ({
  value,
  get label() { return TIMELINE_KIND_LABELS[value]; },
}));

const csfOptions = CSF_FUNCTIONS.map((value) => ({
  value,
  get label() { return CSF_FUNCTION_LABELS[value]; },
}));

function isManualKind(value: string | null | undefined): value is TimelineEntryKind {
  return typeof value === "string" && (MANUAL_TIMELINE_KINDS as readonly string[]).includes(value);
}

function isCsfFunction(value: string | null | undefined): value is CsfFunction {
  return typeof value === "string" && (CSF_FUNCTIONS as readonly string[]).includes(value);
}

/**
 * Append-only drawer for recording an immutable incident timeline entry (IAN-98 Acceptance 5).
 * Entries cannot be edited or deleted; corrections are recorded as new entries.
 */
export function TimelineEntryDrawer({
  access,
  isOpen,
  incident,
  entries,
  onClose,
  onSaved,
  onAccessChange,
}: TimelineEntryDrawerProps) {
  const { t } = useTranslation("incidents-actions-registers");
  const initialPhase = defaultCsfFunctionForTimelineKind("investigation");
  const [entryKind, setEntryKind] = useState<TimelineEntryKind>("investigation");
  const [csfFunction, setCsfFunction] = useState<CsfFunction | null>(initialPhase);
  const [phaseManuallyChosen, setPhaseManuallyChosen] = useState(false);
  const [occurredAt, setOccurredAt] = useState<UtcDateTimeDraft>(emptyDateTimeDraft);
  const [correctionOfEntryId, setCorrectionOfEntryId] = useState<string | null>(null);
  const [selectedCorrection, setSelectedCorrection] = useState<CorrectionCandidate | null>(null);
  const [correctionCursors, setCorrectionCursors] = useState<string[]>([]);
  const [summary, setSummary] = useState("");
  const [body, setBody] = useState("");
  const [problems, setProblems] = useState<FieldProblems<TimelineField>>({});
  const [dateProblem, setDateProblem] = useState<{ part: "date" | "time"; message: string } | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncAfterTimelineAppend } = useIncidentCacheSync(access);

  const activeCorrectionCursor = correctionCursors.at(-1) ?? null;
  const pagedTimeline = useIncidentTimelinePage(
    access,
    incident.id,
    activeCorrectionCursor,
    isOpen && entryKind === "correction" && correctionCursors.length > 0,
    onAccessChange,
  );

  useEffect(() => {
    if (!isOpen) return;
    setEntryKind("investigation");
    setCsfFunction(defaultCsfFunctionForTimelineKind("investigation"));
    setPhaseManuallyChosen(false);
    setOccurredAt(emptyDateTimeDraft());
    setCorrectionOfEntryId(null);
    setSelectedCorrection(null);
    setCorrectionCursors([]);
    setSummary("");
    setBody("");
    setProblems({});
    setDateProblem(null);
    write.clearError();
  }, [incident.id, isOpen]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const pageEntries: readonly CorrectionCandidate[] = correctionCursors.length === 0
    ? (entries ?? [])
    : (pagedTimeline.data?.entries ?? []);
  const correctionNextBefore = correctionCursors.length === 0
    ? (incident.timelineNextBefore ?? null)
    : (pagedTimeline.data?.nextBefore ?? null);
  const correctionPageNumber = correctionCursors.length + 1;

  const visibleCorrectionEntries = useMemo(() => {
    const byId = new Map<string, CorrectionCandidate>();
    if (selectedCorrection) byId.set(selectedCorrection.id, selectedCorrection);
    for (const entry of pageEntries) byId.set(entry.id, entry);
    return [...byId.values()];
  }, [pageEntries, selectedCorrection]);

  const correctionOptions = useMemo(
    () => visibleCorrectionEntries.map((entry) => ({
      value: entry.id,
      label: timelineText(entry.summary),
      description: formatDateTime(entry.occurredAt),
    })),
    [visibleCorrectionEntries],
  );

  function goToCorrectionPage(targetPage: number) {
    if (targetPage > correctionPageNumber && correctionNextBefore) {
      setCorrectionCursors([...correctionCursors, correctionNextBefore]);
    } else if (targetPage < correctionPageNumber) {
      setCorrectionCursors(correctionCursors.slice(0, Math.max(targetPage - 1, 0)));
    }
  }

  const isDirty =
    entryKind !== "investigation"
    || csfFunction !== initialPhase
    || !sameDateTimeDraft(occurredAt, emptyDateTimeDraft())
    || correctionOfEntryId !== null
    || summary !== ""
    || body !== "";

  function clearField(field: TimelineField) {
    setProblems((current) => clearFieldProblem(current, field));
  }

  function validateSummary(): FieldProblem<TimelineField> | null {
    return isValidIncidentText(summary, MAX_TITLE_CHARS)
      ? null
      : { field: "summary", message: t("enterASummaryOfUpToCharacters", { limit: formatCount(MAX_TITLE_CHARS) }) };
  }

  function validateBody(): FieldProblem<TimelineField> | null {
    return isValidIncidentText(body, MAX_TEXT_CHARS)
      ? null
      : { field: "body", message: t("enterDetailsOfUpToCharacters", { limit: formatCount(MAX_TEXT_CHARS) }) };
  }

  function blurOccurredAt() {
    if (!occurredAt.date.trim() && !occurredAt.time.trim()) return;
    const parsed = parseUtcDateTime(occurredAt, t("occurredTime"), false);
    setDateProblem(parsed.kind === "invalid" ? { part: parsed.part, message: parsed.message } : null);
  }

  function submit() {
    if (write.busy) return;
    const summaryError = validateSummary();
    const bodyError = validateBody();
    const parsedTime = parseUtcDateTime(occurredAt, t("occurredTime"), false);
    const nextDateProblem = parsedTime.kind === "invalid"
      ? { part: parsedTime.part, message: parsedTime.message }
      : null;

    const nextProblems = withProblems({}, summaryError, bodyError);
    setProblems(nextProblems);
    setDateProblem(nextDateProblem);

    if (hasFieldProblems(nextProblems) || nextDateProblem) {
      setFocusCount((count) => count + 1);
      return;
    }

    void write.run(
      (requestId, signal) => appendTimelineEntry(
        access,
        incident.id,
        requestId,
        {
          entryKind,
          csfFunction,
          occurredAt: parsedTime.kind === "valid" ? parsedTime.iso : null,
          summary: trimText(summary),
          body: trimText(body),
          correctionOfEntryId: entryKind === "correction" ? correctionOfEntryId : null,
        },
        signal,
      ),
      (response) => {
        syncAfterTimelineAppend(incident.id);
        onSaved(response.entry, t("timelineEntryAdded"));
      },
    );
  }

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={t("addTimelineEntry")}
      subtitle={`${incident.reference} · ${incident.title}`}
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("addTimelineEntry")}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      onFormChange={write.clearError}
      formRef={formRef}
    >
      <FormSection isDescriptionShown title={t("sectionEntry")} description={t("permanentLogEntryHelp")}>
      <Selector
        label={t("entryKind")}
        options={kindOptions}
        value={entryKind}
        onChange={(value) => {
          if (isManualKind(value)) {
            setEntryKind(value);
            if (!phaseManuallyChosen) setCsfFunction(defaultCsfFunctionForTimelineKind(value));
            if (value !== "correction") {
              setCorrectionOfEntryId(null);
              setSelectedCorrection(null);
              setCorrectionCursors([]);
            }
          }
        }}
        isDisabled={write.busy}
      />

      {entryKind === "correction" && (correctionOptions.length > 0 || correctionPageNumber > 1 || correctionNextBefore !== null) && (
        <TightStack>
          {correctionCursors.length > 0 && pagedTimeline.isError && (
            <PageFailure
              kind="load"
              title={t("couldNotLoadOlderTimelineEntries")}
              action={(
                <Button
                  type="button"
                  label={t("retry")}
                  variant="secondary"
                  isDisabled={write.busy}
                  onClick={pagedTimeline.retry}
                />
              )}
            />
          )}
          {correctionCursors.length > 0 && pagedTimeline.isLoading ? (
            <RegionSkeleton label={t("loadingTimelineEntries")} rows={1} />
          ) : (
            <Selector
              label={t("correctsEntry")}
              labelTooltip={t("selectTheEarlierTimelineEntryThisCorrection")}
              options={correctionOptions}
              value={correctionOfEntryId}
              onChange={(value) => {
                const nextId = value || null;
                setCorrectionOfEntryId(nextId);
                setSelectedCorrection(nextId ? (visibleCorrectionEntries.find((item) => item.id === nextId) ?? null) : null);
              }}
              hasClear
              isOptional
              isDisabled={write.busy}
            />
          )}
          {(correctionPageNumber > 1 || correctionNextBefore !== null) && (
            <Pager
              label={t("timelineEntryPages")}
              page={correctionPageNumber}
              pageSize={REGISTER_PAGE_SIZE}
              itemCount={pageEntries.length}
              hasMore={correctionNextBefore !== null}
              isDisabled={write.busy || pagedTimeline.isFetching}
              onChange={goToCorrectionPage}
            />
          )}
        </TightStack>
      )}

      <TextInput
        label={t("summary")}
        value={summary}
        onChange={(value) => { setSummary(value); clearField("summary"); }}
        onBlur={() => { if (summary.trim()) setProblems((current) => withProblems(current, validateSummary())); }}
        hasAutoFocus
        isDisabled={write.busy}
        status={fieldStatus(problems, "summary")}
      />

      <TextArea
        label={entryKind === "correction" ? t("correctionNote") : t("details")}
        labelTooltip={
          entryKind === "correction"
            ? t("explainWhatChangedAndRecordTheCorrected")
            : t("actionsTakenEvidencePreservedOrDecisionsMade")
        }
        value={body}
        onChange={(value) => { setBody(value); clearField("body"); }}
        onBlur={() => { if (body.trim()) setProblems((current) => withProblems(current, validateBody())); }}
        rows={4}
        maxLength={MAX_TEXT_CHARS}
        isDisabled={write.busy}
        status={fieldStatus(problems, "body")}
      />
      </FormSection>

      <FormSection title={t("phaseAndTime")}>
      <Selector
        label={t("responsePhase")}
        options={csfOptions}
        value={csfFunction}
        onChange={(value) => {
          setPhaseManuallyChosen(true);
          setCsfFunction(isCsfFunction(value) ? value : null);
        }}
        hasClear
        isOptional
        isDisabled={write.busy}
      />

      <DateTimeField
        label={t("occurred")}
        description={t("leaveBlankToUseTheCurrentUTC")}
        value={occurredAt}
        onChange={(value) => { setOccurredAt(value); setDateProblem(null); }}
        onBlur={blurOccurredAt}
        isOptional
        isDisabled={write.busy}
        error={dateProblem}
      />
      </FormSection>
    </FormDrawer>
  );
}
