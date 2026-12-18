import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/securityOperations";
import { formatCount } from "../ui/format";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Token } from "@astryxdesign/core/Token";
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import {
  classificationLabels,
  listDocuments,
  type EvidenceDocument,
} from "../evidence-documents/transport";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { ItemLines, PageFailure, TokenList } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CHANGE_OUTCOMES, CHANGE_OUTCOME_LABEL_KEYS, CHANGE_TEXT_MAX } from "./constants";
import {
  ChangeApiError,
  ChangeScopeError,
  changeErrorKey,
  implementChangeRecord,
} from "./transport";
import type { ChangeImplementationDrawerProps, ChangeOutcome } from "./types";

type ImplementationField = "actualDate" | "actualTime" | "outcome" | "notes";

const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
const UTC_TIME_PATTERN = /^([01]\d|2[0-3]):([0-5]\d)$/;

const OUTCOME_DESCRIPTION_KEYS: Record<ChangeOutcome, string> = {
  successful: "changes.successfulHelp",
  rolled_back: "changes.rolledBackHelp",
  failed: "changes.failedHelp",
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
  state: { actualDate: string; actualTime: string; outcome: ChangeOutcome | null; notes: string },
  dateRejected: boolean,
): FieldProblem<ImplementationField> | null {
  switch (field) {
    case "actualDate":
      if (dateRejected || !isValidIsoCalendarDate(state.actualDate)) {
        return { field, message: "changes.invalidImplementationDate" };
      }
      return null;
    case "actualTime":
      if (!UTC_TIME_PATTERN.test(state.actualTime.trim())) {
        return { field, message: "changes.invalidTime" };
      }
      return null;
    case "outcome":
      return state.outcome !== null && CHANGE_OUTCOMES.includes(state.outcome)
        ? null
        : { field, message: "changes.outcomeRequired" };
    case "notes":
      return [...state.notes.trim()].length > CHANGE_TEXT_MAX
        ? { field, message: "changes.maxCharacters" }
        : null;
  }
}

const VALIDATION_ORDER: readonly ImplementationField[] = ["actualDate", "actualTime", "outcome", "notes"];

const IMPLEMENT_ERROR_OVERRIDES: Readonly<Record<string, string>> = {
  invalid_state_transition: "changes.implementationBlocked",
  request_id_reused: "changes.implementationReused",
};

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
  const { t } = useTranslation("security-operations");
  const [openedTime, setOpenedTime] = useState(() => nowUtcParts());
  const [actualDate, setActualDate] = useState(openedTime.date);
  const [actualTime, setActualTime] = useState(openedTime.time);
  const [dateRejected, setDateRejected] = useState(false);
  const [outcome, setOutcome] = useState<ChangeOutcome | null>(null);
  const [notes, setNotes] = useState("");
  const [selectedDocs, setSelectedDocs] = useState<EvidenceDocument[]>([]);
  const [docSearch, setDocSearch] = useState("");
  const [docCursors, setDocCursors] = useState<string[]>([]);
  const [documents, setDocuments] = useState<EvidenceDocument[] | null>(null);
  const [olderDocuments, setOlderDocuments] = useState<string | null>(null);
  const [loadingDocs, setLoadingDocs] = useState(false);
  const [docsError, setDocsError] = useState("");
  const [docsReloadKey, setDocsReloadKey] = useState(0);
  const [problemKey, setProblem] = useState<FieldProblem<ImplementationField> | null>(null);
  const [errorKey, setErrorKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [focusTick, setFocusTick] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(createRequestId());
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
    setOutcome(null);
    setNotes("");
    setSelectedDocs([]);
    setDocSearch("");
    setDocCursors([]);
    setProblem(null);
    setErrorKey("");
    setBusy(false);
    requestIdRef.current = createRequestId();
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
        if (failure instanceof ApiError && failure.status === 401) {
          onAccessChange(failure);
          return;
        }
        setDocsError("changes.documentsLoadFailed");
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

  const problem = problemKey && {
    field: problemKey.field,
    message: t(problemKey.message, { limit: formatCount(CHANGE_TEXT_MAX) }),
  };
  const serverError = useServerError(errorKey ? t(errorKey) : "", problem);
  const open = Boolean(isOpen && record);

  const isUnapprovedNormal = Boolean(record && record.changeType === "normal" && record.state !== "approved");
  const isEmergencyAwaitingPostHoc = Boolean(record && record.changeType === "emergency" && record.approvedAt === null);
  const isDirty = open && (
    actualDate !== openedTime.date
    || actualTime !== openedTime.time
    || dateRejected
    || outcome !== null
    || notes !== ""
    || selectedDocs.length > 0
  );

  function clearProblem(field: ImplementationField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  function validateOnBlur(
    field: ImplementationField,
    override?: Partial<{ actualDate: string; actualTime: string; outcome: ChangeOutcome | null; notes: string }>,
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
    if (outcome === null) return;

    setProblem(null);
    setErrorKey("");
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
      requestIdRef.current = createRequestId();
      const message = result.change.state === "implemented_without_approval"
        ? t("changes.unapprovedImplementation", { title: result.change.title })
        : t("changes.implementationSaved", { title: result.change.title });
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
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      setErrorKey(
        changeErrorKey(failure, "changes.implementationFailed", IMPLEMENT_ERROR_OVERRIDES),
      );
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
    requestIdRef.current = createRequestId();
  }

  return (
    <FormDrawer
      isOpen={open}
      title={t("changes.recordImplementation")}
      subtitle={record?.title}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("changes.recordImplementation")}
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
          title={t("changes.beforeApproval")}
          description={t("changes.beforeApprovalHelp")}
        />
      )}

      <FormSection
        isDescriptionShown
        title={t("changes.implementation")}
        description={isEmergencyAwaitingPostHoc
          ? t("changes.emergencyHelp")
          : undefined}
      >
      <FieldPair>
        <DateField
          label={t("changes.actualDate")}
          value={toDateFieldValue(actualDate)}
          isDisabled={busy}
          onChange={(next) => {
            const str = next ?? "";
            committedDateRef.current.value = str;
            setActualDate(str);
            clearProblem("actualDate");
            requestIdRef.current = createRequestId();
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
            ?? (dateRejected ? { type: "error", message: t("changes.invalidImplementationDate") } : undefined)}
        />
        <TextInput
          label={t("changes.actualTimeUTC")}
          placeholder={t("changes.exampleActual")}
          value={actualTime}
          isDisabled={busy}
          onChange={(next) => {
            setActualTime(next);
            clearProblem("actualTime");
            requestIdRef.current = createRequestId();
          }}
          onBlur={() => validateOnBlur("actualTime")}
          status={fieldStatus(problem, "actualTime")}
        />
      </FieldPair>

      <RadioList
        label={t("changes.outcome")}
        value={outcome ?? ""}
        isDisabled={busy}
        status={fieldStatus(problem, "outcome")}
        onChange={(next) => {
          if (CHANGE_OUTCOMES.includes(next as ChangeOutcome)) {
            setOutcome(next as ChangeOutcome);
            clearProblem("outcome");
            requestIdRef.current = createRequestId();
          }
        }}
      >
        {CHANGE_OUTCOMES.map((value) => (
          <RadioListItem
            key={value}
            value={value}
            label={t(CHANGE_OUTCOME_LABEL_KEYS[value])}
            description={t(OUTCOME_DESCRIPTION_KEYS[value])}
            align="first-line"
          />
        ))}
      </RadioList>

      <TextArea
        label={t("changes.implementationNotes")}
        labelTooltip={t("changes.implementationNotesHelp")}
        isOptional
        value={notes}
        rows={3}
        isDisabled={busy}
        onChange={(next) => {
          setNotes(next);
          clearProblem("notes");
          requestIdRef.current = createRequestId();
        }}
        onBlur={() => validateOnBlur("notes")}
        status={fieldStatus(problem, "notes")}
      />
      </FormSection>

      <FormSection title={t("changes.evidence")}>
        <TextInput
          label={t("changes.searchDocuments")}
          labelTooltip={t("changes.searchDocumentsHelp")}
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
          <ItemLines>
            <Text type="supporting" color="secondary">
              {t("changes.selectedCount", { count: selectedDocs.length, value: formatInlineCount(selectedDocs.length) })}
            </Text>
            <TokenList aria-label={t("changes.selectedDocuments")}>
              {selectedDocs.map((doc) => (
                <Token
                  key={doc.id}
                  label={doc.title}
                  isDisabled={busy}
                  onRemove={() => {
                    setSelectedDocs((current) => current.filter((item) => item.id !== doc.id));
                    requestIdRef.current = createRequestId();
                  }}
                />
              ))}
            </TokenList>
          </ItemLines>
        )}

        {docsError && (
          <PageFailure
            kind="load"
            title={t(docsError)}
            action={(
              <Button
                type="button"
                label={t("changes.retry")}
                variant="secondary"
                isDisabled={busy || loadingDocs}
                onClick={() => setDocsReloadKey((count) => count + 1)}
              />
            )}
          />
        )}

        {documents === null && loadingDocs && !docsError && (
          <RegionSkeleton label={t("changes.loadingDocuments")} rows={2} />
        )}

        {documents !== null && documents.length === 0 && !docsError && (
          <Text color="secondary">
            {docSearch.trim()
              ? t("changes.noMatchingDocuments")
              : t("changes.noUploadedDocuments")}
          </Text>
        )}

        {documents !== null && documents.length > 0 && (
          <CheckboxList
            label={t("changes.evidenceDocuments")}
            value={selectedDocIds.filter((id) => documents.some((doc) => doc.id === id))}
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
                    {t("changes.classificationVersion", {
                      classification: classificationLabels[doc.classification],
                      value: formatInlineCount(doc.versionCount),
                    })}
                  </Text>
                )}
              />
            ))}
          </CheckboxList>
        )}

        {(docPage > 1 || olderDocuments !== null) && !docsError && (
          <Pager
            label={t("changes.documentPages")}
            page={docPage}
            pageSize={REGISTER_PAGE_SIZE}
            itemCount={documents?.length ?? 0}
            hasMore={olderDocuments !== null}
            isDisabled={busy || loadingDocs}
            onChange={handleDocumentPageChange}
          />
        )}
      </FormSection>
    </FormDrawer>
  );
}

export default ChangeImplementationDrawer;
