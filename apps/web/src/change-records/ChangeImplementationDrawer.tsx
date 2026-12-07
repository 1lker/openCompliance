import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { HStack } from "@astryxdesign/core/HStack";
import { Pagination } from "@astryxdesign/core/Pagination";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Token } from "@astryxdesign/core/Token";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError } from "../api";
import {
  DocumentApiError,
  classificationLabels,
  listDocuments,
  type EvidenceDocument,
} from "../evidence-documents/transport";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CHANGE_OUTCOMES, CHANGE_OUTCOME_LABELS, CHANGE_TEXT_MAX } from "./constants";
import {
  ChangeApiError,
  ChangeScopeError,
  implementChangeRecord,
  newChangeRequestId,
} from "./transport";
import type { ChangeImplementationDrawerProps, ChangeOutcome } from "./types";

type ImplementationField = "actualDate" | "actualTime" | "outcome" | "notes";

const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
const UTC_TIME_PATTERN = /^([01]\d|2[0-3]):([0-5]\d)$/;

const OUTCOME_DESCRIPTIONS: Record<ChangeOutcome, string> = {
  successful: "The change was applied and post-change verification succeeded.",
  rolled_back: "The change was reverted using the rollback plan.",
  failed: "The change failed to apply or verify cleanly.",
};

function nowUtcParts(): { date: string; time: string } {
  const iso = new Date().toISOString();
  return { date: iso.slice(0, 10), time: iso.slice(11, 16) };
}

function isValidIsoCalendarDate(value: string): boolean {
  const match = ISO_DATE_PATTERN.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function toDateFieldValue(value: string): DateInputProps["value"] {
  return isValidIsoCalendarDate(value) ? (value as DateInputProps["value"]) : undefined;
}

function focusFirstInvalid(form: HTMLFormElement | null) {
  const target = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (!target) return;
  if (target.matches("input, textarea, select, button, [tabindex]")) {
    target.focus();
  } else {
    (target.querySelector<HTMLElement>("input:checked, input, textarea, select, button") ?? target).focus();
  }
}

function validateField(
  field: ImplementationField,
  state: { actualDate: string; actualTime: string; outcome: ChangeOutcome; notes: string },
  dateRejected: boolean,
): FieldProblem<ImplementationField> | null {
  switch (field) {
    case "actualDate":
      if (dateRejected || !isValidIsoCalendarDate(state.actualDate)) {
        return { field, message: "Enter a valid implementation date (UTC)." };
      }
      return null;
    case "actualTime":
      if (!UTC_TIME_PATTERN.test(state.actualTime.trim())) {
        return { field, message: "Enter a 24-hour UTC time as HH:MM, such as 14:30." };
      }
      return null;
    case "outcome":
      return CHANGE_OUTCOMES.includes(state.outcome) ? null : { field, message: "Choose an implementation outcome." };
    case "notes":
      return [...state.notes.trim()].length > CHANGE_TEXT_MAX
        ? { field, message: `Use ${CHANGE_TEXT_MAX.toLocaleString("en")} characters or fewer.` }
        : null;
  }
}

const VALIDATION_ORDER: readonly ImplementationField[] = ["actualDate", "actualTime", "outcome", "notes"];

function errorMessageForCode(error: ChangeApiError): string {
  switch (error.code) {
    case "unknown_evidence_document":
      return "One or more selected evidence documents are no longer available. Review your selection and try again.";
    case "invalid_state_transition":
      return "Implementation cannot be recorded for this change in its current state.";
    case "request_id_reused":
      return "This implementation request could not be reused. Try saving again.";
    default:
      return error.message || "Could not record the implementation. Try again.";
  }
}

/**
 * Form drawer for recording when and how a non-code change was implemented, its outcome,
 * implementation notes, and linked Evidence documents (IAN-60). Warns clearly when recording
 * implementation for an unapproved normal change (Acceptance 1).
 */
export function ChangeImplementationDrawer({
  isOpen,
  access,
  record,
  onClose,
  onSaved,
  onAccessChange,
}: ChangeImplementationDrawerProps) {
  const [openedTime, setOpenedTime] = useState(() => nowUtcParts());
  const [actualDate, setActualDate] = useState(openedTime.date);
  const [actualTime, setActualTime] = useState(openedTime.time);
  const [dateRejected, setDateRejected] = useState(false);
  const [outcome, setOutcome] = useState<ChangeOutcome>("successful");
  const [notes, setNotes] = useState("");
  const [selectedDocs, setSelectedDocs] = useState<EvidenceDocument[]>([]);
  const [docSearch, setDocSearch] = useState("");
  const [docCursors, setDocCursors] = useState<string[]>([]);
  const [documents, setDocuments] = useState<EvidenceDocument[] | null>(null);
  const [olderDocuments, setOlderDocuments] = useState<string | null>(null);
  const [loadingDocs, setLoadingDocs] = useState(false);
  const [docsError, setDocsError] = useState("");
  const [docsReloadKey, setDocsReloadKey] = useState(0);
  const [problem, setProblem] = useState<FieldProblem<ImplementationField> | null>(null);
  const [errorText, setErrorText] = useState("");
  const [busy, setBusy] = useState(false);
  const [focusTick, setFocusTick] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(newChangeRequestId());
  const submitControllerRef = useRef<AbortController | null>(null);
  const docsControllerRef = useRef<AbortController | null>(null);
  const committedDateRef = useRef<{ value: string; rejected: boolean }>({ value: openedTime.date, rejected: false });

  useEffect(() => {
    if (!isOpen) {
      submitControllerRef.current?.abort();
      docsControllerRef.current?.abort();
      return;
    }
    const now = nowUtcParts();
    setOpenedTime(now);
    setActualDate(now.date);
    setActualTime(now.time);
    setDateRejected(false);
    committedDateRef.current = { value: now.date, rejected: false };
    setOutcome("successful");
    setNotes("");
    setSelectedDocs([]);
    setDocSearch("");
    setDocCursors([]);
    setProblem(null);
    setErrorText("");
    setBusy(false);
    requestIdRef.current = newChangeRequestId();
  }, [isOpen, record?.id]);

  useEffect(() => () => {
    submitControllerRef.current?.abort();
    docsControllerRef.current?.abort();
  }, []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  const currentDocBefore = docCursors.at(-1) ?? null;
  const docPage = docCursors.length + 1;

  function loadDocumentsPage(searchTerm: string, before: string | null) {
    docsControllerRef.current?.abort();
    const controller = new AbortController();
    docsControllerRef.current = controller;
    setLoadingDocs(true);
    setDocsError("");
    listDocuments({ search: searchTerm, classification: null }, before, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
        setDocuments(page.documents);
        setOlderDocuments(page.nextBefore);
      },
      (failure) => {
        if (controller.signal.aborted) return;
        if (failure instanceof DocumentApiError && failure.status === 401) {
          onAccessChange(failure);
          return;
        }
        setDocsError("Evidence documents could not be loaded. You can still record implementation without linking documents.");
      },
    ).finally(() => {
      if (!controller.signal.aborted) setLoadingDocs(false);
    });
    return controller;
  }

  useEffect(() => {
    if (!isOpen || !record) return;
    setDocuments(null);
    setOlderDocuments(null);
    const controller = loadDocumentsPage(docSearch, currentDocBefore);
    return () => controller.abort();
  }, [isOpen, record?.id, docSearch, currentDocBefore, docsReloadKey]);

  function handleDocSearchChange(next: string) {
    setDocSearch(next);
    setDocCursors([]);
  }

  function handleDocumentPageChange(targetPage: number) {
    if (loadingDocs || busy) return;
    if (targetPage > docPage && olderDocuments) {
      setDocCursors((current) => [...current, olderDocuments]);
    } else if (targetPage < docPage) {
      setDocCursors((current) => current.slice(0, Math.max(0, targetPage - 1)));
    }
  }

  const knownDocumentsById = useMemo(() => {
    const map = new Map<string, EvidenceDocument>();
    for (const doc of selectedDocs) map.set(doc.id, doc);
    for (const doc of documents ?? []) map.set(doc.id, doc);
    return map;
  }, [selectedDocs, documents]);

  const selectedDocIds = useMemo(() => selectedDocs.map((doc) => doc.id), [selectedDocs]);

  const serverError = useServerError(errorText, problem);
  const open = Boolean(isOpen && record);

  const isUnapprovedNormal = Boolean(record && record.changeType === "normal" && record.state !== "approved");
  const isEmergencyAwaitingPostHoc = Boolean(record && record.changeType === "emergency" && record.approvedAt === null);
  const isDirty = open && (
    actualDate !== openedTime.date
    || actualTime !== openedTime.time
    || dateRejected
    || outcome !== "successful"
    || notes !== ""
    || selectedDocs.length > 0
  );

  function clearProblem(field: ImplementationField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  function validateOnBlur(
    field: ImplementationField,
    override?: Partial<{ actualDate: string; actualTime: string; outcome: ChangeOutcome; notes: string }>,
    overrideDateRejected?: boolean,
  ) {
    const next = validateField(
      field,
      { actualDate, actualTime, outcome, notes, ...override },
      overrideDateRejected ?? dateRejected,
    );
    if (next) setProblem((current) => current ?? next);
    else if (problem?.field === field) setProblem(null);
  }

  async function submit() {
    if (busy || !record) return;
    const state = { actualDate, actualTime, outcome, notes };
    for (const field of VALIDATION_ORDER) {
      const next = validateField(field, state, dateRejected);
      if (next) {
        setProblem(next);
        setFocusTick((count) => count + 1);
        return;
      }
    }

    setProblem(null);
    setErrorText("");
    serverError.submitted();
    setBusy(true);
    submitControllerRef.current?.abort();
    const controller = new AbortController();
    submitControllerRef.current = controller;

    try {
      const result = await implementChangeRecord(
        access,
        record.id,
        {
          requestId: requestIdRef.current,
          actualAt: `${actualDate}T${actualTime.trim()}:00Z`,
          outcome,
          notes: notes.trim() || null,
          evidenceDocumentIds: selectedDocIds,
        },
        controller.signal,
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = newChangeRequestId();
      const message = result.change.state === "implemented_without_approval"
        ? `${result.change.title} recorded as implemented without approval.`
        : `Implementation recorded for ${result.change.title}.`;
      onSaved(result.change, message);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ChangeScopeError) {
        onAccessChange();
        return;
      }
      if (failure instanceof ChangeApiError) {
        if (failure.code === "request_id_reused") {
          requestIdRef.current = newChangeRequestId();
        }
        setErrorText(errorMessageForCode(failure));
      } else {
        setErrorText("Could not record the implementation. Try again.");
      }
    } finally {
      if (submitControllerRef.current === controller) {
        submitControllerRef.current = null;
        setBusy(false);
      }
    }
  }

  function handleToggleDocuments(nextIds: string[]) {
    const nextSet = new Set(nextIds);
    const visibleIds = new Set((documents ?? []).map((doc) => doc.id));
    // Keep selections from pages/searches not currently visible, plus newly checked visible items.
    const retainedHidden = selectedDocs.filter((doc) => !visibleIds.has(doc.id));
    const chosenVisible = [...nextSet]
      .filter((id) => visibleIds.has(id))
      .map((id) => knownDocumentsById.get(id))
      .filter((doc): doc is EvidenceDocument => doc !== undefined);
    setSelectedDocs([...retainedHidden, ...chosenVisible]);
    requestIdRef.current = newChangeRequestId();
  }

  return (
    <FormDrawer
      isOpen={open}
      title="Record implementation"
      subtitle={record?.title}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Record implementation"
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
    >
      {isUnapprovedNormal && (
        <Banner
          status="warning"
          role="alert"
          title="Implementing before approval"
          description="This normal change has not been approved yet. Recording implementation now will mark it as Implemented without approval so the register reflects what happened."
        />
      )}

      {isEmergencyAwaitingPostHoc && (
        <Text type="supporting" color="secondary">
          This emergency change remains marked emergency permanently and requires independent post-hoc approval after implementation.
        </Text>
      )}

      <HStack gap={3} wrap="wrap" vAlign="start">
        <DateField
          label="Actual date (UTC)"
          description="Day the change was executed."
          value={toDateFieldValue(actualDate)}
          isDisabled={busy}
          onChange={(next) => {
            const str = next ?? "";
            committedDateRef.current.value = str;
            setActualDate(str);
            clearProblem("actualDate");
            requestIdRef.current = newChangeRequestId();
          }}
          onEntryErrorChange={(entry) => {
            const rejected = entry !== null;
            committedDateRef.current.rejected = rejected;
            setDateRejected(rejected);
            if (!rejected) clearProblem("actualDate");
          }}
          onBlur={() => {
            const { value, rejected } = committedDateRef.current;
            validateOnBlur("actualDate", { actualDate: value }, rejected);
          }}
          status={fieldStatus(problem, "actualDate")
            ?? (dateRejected ? { type: "error", message: "Enter a valid implementation date (UTC)." } : undefined)}
        />
        <TextInput
          label="Actual time (UTC)"
          description="24-hour HH:MM (e.g. 14:30)."
          placeholder="14:30"
          value={actualTime}
          isDisabled={busy}
          onChange={(next) => {
            setActualTime(next);
            clearProblem("actualTime");
            requestIdRef.current = newChangeRequestId();
          }}
          onBlur={() => validateOnBlur("actualTime")}
          status={fieldStatus(problem, "actualTime")}
        />
      </HStack>

      <RadioList
        label="Outcome"
        value={outcome}
        width="100%"
        isDisabled={busy}
        status={fieldStatus(problem, "outcome")}
        onChange={(next) => {
          if (CHANGE_OUTCOMES.includes(next as ChangeOutcome)) {
            setOutcome(next as ChangeOutcome);
            clearProblem("outcome");
            requestIdRef.current = newChangeRequestId();
          }
        }}
      >
        {CHANGE_OUTCOMES.map((value) => (
          <RadioListItem
            key={value}
            value={value}
            label={CHANGE_OUTCOME_LABELS[value]}
            description={OUTCOME_DESCRIPTIONS[value]}
            align="first-line"
          />
        ))}
      </RadioList>

      <TextArea
        label="Implementation notes"
        description="Execution details, post-change verification checks, or rollback observations."
        isOptional
        value={notes}
        rows={3}
        isDisabled={busy}
        onChange={(next) => {
          setNotes(next);
          clearProblem("notes");
          requestIdRef.current = newChangeRequestId();
        }}
        onBlur={() => validateOnBlur("notes")}
        status={fieldStatus(problem, "notes")}
      />

      <VStack gap={3}>
        <TextInput
          label="Search evidence documents"
          description="Optional. Link existing Evidence documents such as before/after screenshots, audit logs, or config exports."
          type="search"
          startIcon="search"
          hasClear
          isOptional
          value={docSearch}
          isDisabled={busy}
          onChange={handleDocSearchChange}
          onKeyDown={(event) => {
            if (event.key === "Enter") event.preventDefault();
          }}
        />

        {selectedDocs.length > 0 && (
          <VStack gap={1}>
            <Text type="supporting" color="secondary">
              {selectedDocs.length === 1 ? "1 evidence document selected" : `${selectedDocs.length} evidence documents selected`}
            </Text>
            <HStack gap={2} wrap="wrap" role="list" aria-label="Selected evidence documents">
              {selectedDocs.map((doc) => (
                <VStack key={doc.id} role="listitem">
                  <Token
                    label={doc.title}
                    isDisabled={busy}
                    onRemove={() => {
                      setSelectedDocs((current) => current.filter((item) => item.id !== doc.id));
                      requestIdRef.current = newChangeRequestId();
                    }}
                  />
                </VStack>
              ))}
            </HStack>
          </VStack>
        )}

        {docsError && (
          <Banner
            status="warning"
            title={docsError}
            endContent={(
              <Button
                type="button"
                label="Retry"
                variant="secondary"
                isDisabled={busy || loadingDocs}
                onClick={() => setDocsReloadKey((count) => count + 1)}
              />
            )}
          />
        )}

        {documents === null && loadingDocs && !docsError && (
          <VStack gap={2} role="status" aria-label="Loading evidence documents">
            <Skeleton width="100%" height="var(--spacing-8)" />
            <Skeleton width="100%" height="var(--spacing-8)" />
          </VStack>
        )}

        {documents !== null && documents.length === 0 && !docsError && (
          <Text type="supporting" color="secondary">
            {docSearch.trim()
              ? "No evidence documents match your search."
              : "No evidence documents are uploaded yet. You can record implementation now without linking documents."}
          </Text>
        )}

        {documents !== null && documents.length > 0 && (
          <CheckboxList
            label="Evidence documents"
            value={selectedDocIds.filter((id) => documents.some((doc) => doc.id === id))}
            hasDividers
            isDisabled={busy}
            onChange={handleToggleDocuments}
          >
            {documents.map((doc) => (
              <CheckboxListItem
                key={doc.id}
                value={doc.id}
                align="first-line"
                label={<Text as="span" dir="auto">{doc.title}</Text>}
                description={(
                  <Text type="supporting">
                    {classificationLabels[doc.classification]} · Version {doc.versionCount}
                  </Text>
                )}
              />
            ))}
          </CheckboxList>
        )}

        {(docPage > 1 || olderDocuments !== null) && !docsError && (
          <Pagination
            variant="none"
            label="Evidence document pages"
            page={docPage}
            hasMore={olderDocuments !== null}
            isDisabled={busy || loadingDocs}
            onChange={handleDocumentPageChange}
          />
        )}
      </VStack>
    </FormDrawer>
  );
}

export default ChangeImplementationDrawer;
