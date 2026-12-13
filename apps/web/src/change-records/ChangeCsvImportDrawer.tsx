import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { FileInput } from "@astryxdesign/core/FileInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError } from "../shared/apiError";
import { CONTROL_IMPORT_MAX_BYTES } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import {
  Actions,
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { StatusMark } from "../ui/status/StatusMark";
import {
  CHANGE_ACTION_NOT_FOUND_MESSAGES,
  CHANGE_CATEGORY_SHORT_LABELS,
  CHANGE_SOURCE_NAME_MAX,
  CHANGE_TYPE_LABELS,
} from "./constants";
import {
  ChangeApiError,
  ChangeScopeError,
  changeErrorMessage,
  commitChangeCsvImport,
  previewChangeCsvImport,
} from "./transport";
import type {
  ChangeCsvImportDrawerProps,
  CsvImportPreviewResult,
  CsvImportPreviewRow,
} from "./types";

type CsvField = "sourceName" | "csv";
type InputMode = "upload" | "paste";
type PreviewTableRow = { [K in keyof CsvImportPreviewRow]: CsvImportPreviewRow[K] } & { id: string };

const MAX_CSV_BYTES = CONTROL_IMPORT_MAX_BYTES;

const TEMPLATE_CSV = [
  "title,category,change_type,external_ref,description,system,planned_at,actual_at,approved_at,outcome,risk_impact_note,testing_note,rollback_plan,linked_ticket_ref",
  "\"Update SSO session timeout\",idp-and-sso-policies,normal,CHG-1001,\"Reduce idle admin session timeout to 8 hours\",\"Identity Provider\",2026-12-05T10:00:00Z,2026-12-05T10:15:00Z,2026-12-04T16:00:00Z,successful,\"Affects operator logins only\",\"Verified in staging tenant\",\"Restore prior 24h timeout policy\",OPS-1001",
].join("\n");

function focusFirstInvalid(form: HTMLFormElement | null) {
  const target = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (!target) return;
  if (target.matches("input, textarea, select, button, [tabindex]")) {
    target.focus();
  } else {
    (target.querySelector<HTMLElement>("input:checked, input, textarea, select, button") ?? target).focus();
  }
}

const CSV_PREVIEW_ERROR_OVERRIDES: Readonly<Record<string, string>> = {
  import_too_large: "The CSV is over the 2 MiB import limit. Split it into smaller files.",
  not_found: CHANGE_ACTION_NOT_FOUND_MESSAGES.csvPreview,
};

const CSV_IMPORT_ERROR_OVERRIDES: Readonly<Record<string, string>> = {
  import_too_large: "The CSV is over the 2 MiB import limit. Split it into smaller files.",
  request_id_reused: "This import request could not be reused. Try importing again.",
  not_found: CHANGE_ACTION_NOT_FOUND_MESSAGES.csvImport,
};

function PreviewRowStatus({ status }: { status: CsvImportPreviewRow["status"] }) {
  switch (status) {
    case "new":
      return <StatusMark form="done" label="New" />;
    case "duplicate":
      return <StatusMark form="plain" label="Duplicate" />;
    case "invalid":
      return <StatusMark form="attention" label="Invalid" />;
  }
}

function downloadTemplateCsv() {
  const blob = new Blob([`${TEMPLATE_CSV}\n`], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "change-records-template.csv";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

type ActiveChangeCsvImportDrawerProps = Omit<ChangeCsvImportDrawerProps, "isOpen">;

/** The server's row error ("unknown category 'x'") as a sentence, the way every other message on the screen reads. */
function sentenceCase(message: string): string {
  return message.charAt(0).toUpperCase() + message.slice(1);
}

/**
 * Two-step wide FormDrawer for importing non-code changes from a ticketing system CSV
 * (DESIGN.md 1.6 & 1.7, Acceptance 5). Step 1 uploads or pastes CSV and previews new,
 * duplicate, and invalid rows; Step 2 commits idempotently with zero duplicate creation.
 */
export function ChangeCsvImportDrawer({
  isOpen,
  access,
  onClose,
  onImported,
  onAccessChange,
}: ChangeCsvImportDrawerProps) {
  return (
    <OverlayPresence value={isOpen}>
      <ChangeCsvImportDrawerContent
        access={access}
        onClose={onClose}
        onImported={onImported}
        onAccessChange={onAccessChange}
      />
    </OverlayPresence>
  );
}

function ChangeCsvImportDrawerContent({
  access,
  onClose,
  onImported,
  onAccessChange,
}: ActiveChangeCsvImportDrawerProps) {
  const [sourceName, setSourceName] = useState("");
  const [sourceNameTouched, setSourceNameTouched] = useState(false);
  const [mode, setMode] = useState<InputMode>("upload");
  const [file, setFile] = useState<File | null>(null);
  const [csvText, setCsvText] = useState("");
  const [readingFile, setReadingFile] = useState(false);
  const [preview, setPreview] = useState<CsvImportPreviewResult | null>(null);
  const [problem, setProblem] = useState<FieldProblem<CsvField> | null>(null);
  const [errorText, setErrorText] = useState("");
  const [busy, setBusy] = useState(false);
  const [focusTick, setFocusTick] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(createRequestId());
  const controllerRef = useRef<AbortController | null>(null);
  const fileReadSeqRef = useRef(0);

  useEffect(() => () => {
    controllerRef.current?.abort();
    fileReadSeqRef.current += 1;
  }, []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  const serverError = useServerError(errorText, problem);
  const hasInvalidRows = Boolean(preview && preview.summary.invalidCount > 0);
  const allDuplicates = Boolean(
    preview && preview.summary.invalidCount === 0 && preview.summary.newCount === 0 && preview.summary.duplicateCount > 0,
  );
  const hasNoNewRows = Boolean(preview && preview.summary.newCount === 0);
  const isDirty = !allDuplicates && (sourceName !== "" || csvText !== "" || file !== null || preview !== null);

  const previewRows: PreviewTableRow[] = useMemo(
    () => (preview?.rows ?? []).map((row) => ({ ...row, id: String(row.rowNumber) })),
    [preview],
  );

  const { desktopColumns, narrowColumns } = useMemo(() => {
    const detailText = (row: PreviewTableRow) => (
      row.status === "invalid"
        ? (row.error ? sentenceCase(row.error) : "Invalid row")
        : row.status === "duplicate"
          ? "Already imported; will be skipped"
          : "Will be imported"
    );

    const narrowCols: TableColumn<PreviewTableRow>[] = [
      {
        key: "change",
        header: "Parsed rows",
        width: proportional(1),
        renderCell: (row) => {
          const meta = [
            row.externalRef,
            row.changeType ? CHANGE_TYPE_LABELS[row.changeType] : null,
            row.category ? CHANGE_CATEGORY_SHORT_LABELS[row.category] : null,
            row.systemName,
          ].filter((part): part is string => Boolean(part));
          return (
            <ItemLines>
              <Text dir="auto">Row {row.rowNumber} · {row.title || "Untitled row"}</Text>
              {meta.length > 0 && (
                <InlineFacts>
                  {meta.map((item, idx) => <InlineFact key={idx}>{item}</InlineFact>)}
                </InlineFacts>
              )}
              <InlineRow>
                <PreviewRowStatus status={row.status} />
                <Text type="supporting" color="secondary" dir="auto">{detailText(row)}</Text>
              </InlineRow>
            </ItemLines>
          );
        },
      },
    ];

    const desktopCols: TableColumn<PreviewTableRow>[] = [
      {
        key: "title",
        header: "Change",
        width: proportional(2),
        renderCell: (row) => {
          const meta = [
            `Row ${row.rowNumber}`,
            row.externalRef,
            row.changeType ? CHANGE_TYPE_LABELS[row.changeType] : null,
            row.category ? CHANGE_CATEGORY_SHORT_LABELS[row.category] : null,
            row.systemName,
          ].filter(Boolean).join(" · ");
          return (
            <ItemLines>
              <Text dir="auto">{row.title || "Untitled row"}</Text>
              {meta && <Text type="supporting" color="secondary" dir="auto">{meta}</Text>}
            </ItemLines>
          );
        },
      },
      {
        key: "status",
        header: "Status",
        renderCell: (row) => <PreviewRowStatus status={row.status} />,
      },
      {
        key: "detail",
        header: "Details",
        renderCell: (row) => (
          <Text type="supporting" color="secondary" dir="auto">{detailText(row)}</Text>
        ),
      },
    ];

    return { desktopColumns: desktopCols, narrowColumns: narrowCols };
  }, []);

  function validateSourceName(value: string): FieldProblem<CsvField> | null {
    const trimmed = value.trim();
    if (!trimmed) return { field: "sourceName", message: "Enter the import source name." };
    if ([...trimmed].length > CHANGE_SOURCE_NAME_MAX) {
      return { field: "sourceName", message: `Use ${CHANGE_SOURCE_NAME_MAX} characters or fewer.` };
    }
    return null;
  }

  function validateCsvInput(): FieldProblem<CsvField> | null {
    if (mode === "upload") {
      if (!file && !csvText.trim()) return { field: "csv", message: "Choose a CSV file to preview." };
      if (file && file.size === 0) return { field: "csv", message: "The chosen CSV file is empty." };
      if (file && file.size > MAX_CSV_BYTES) return { field: "csv", message: "The CSV file exceeds the 2 MiB limit." };
    }
    if (!csvText.trim()) return { field: "csv", message: "Paste CSV rows with a header line." };
    if (new TextEncoder().encode(csvText).length > MAX_CSV_BYTES) {
      return { field: "csv", message: "The CSV content exceeds the 2 MiB limit." };
    }
    return null;
  }

  function handleFileChange(next: File | File[] | null) {
    const chosen = Array.isArray(next) ? next[0] ?? null : next;
    setFile(chosen);
    setPreview(null);
    setErrorText("");
    requestIdRef.current = createRequestId();
    if (!chosen) {
      setCsvText("");
      return;
    }
    if (chosen.size === 0) {
      setCsvText("");
      setProblem({ field: "csv", message: "The chosen CSV file is empty." });
      return;
    }
    if (chosen.size > MAX_CSV_BYTES) {
      setCsvText("");
      setProblem({ field: "csv", message: "The CSV file exceeds the 2 MiB limit." });
      return;
    }
    setProblem((current) => (current?.field === "csv" ? null : current));
    const seq = fileReadSeqRef.current + 1;
    fileReadSeqRef.current = seq;
    setReadingFile(true);
    chosen.text().then(
      (text) => {
        if (fileReadSeqRef.current !== seq) return;
        setCsvText(text);
        setReadingFile(false);
      },
      () => {
        if (fileReadSeqRef.current !== seq) return;
        setCsvText("");
        setReadingFile(false);
        setProblem({ field: "csv", message: "Could not read the chosen CSV file." });
      },
    );
  }

  async function runPreview() {
    if (busy || readingFile) return;
    const sourceProblem = validateSourceName(sourceName);
    if (sourceProblem) {
      setProblem(sourceProblem);
      setFocusTick((count) => count + 1);
      return;
    }
    const csvProblem = validateCsvInput();
    if (csvProblem) {
      setProblem(csvProblem);
      setFocusTick((count) => count + 1);
      return;
    }

    setProblem(null);
    setErrorText("");
    serverError.submitted();
    setBusy(true);
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;

    try {
      const result = await previewChangeCsvImport(access, sourceName.trim(), csvText, controller.signal);
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      setPreview(result);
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
      setErrorText(
        changeErrorMessage(
          failure,
          "Could not preview the CSV import. Check the columns and try again.",
          CSV_PREVIEW_ERROR_OVERRIDES,
        ),
      );
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  async function runImport() {
    if (busy || !preview || preview.summary.invalidCount > 0 || preview.summary.newCount === 0) return;
    setErrorText("");
    serverError.submitted();
    setBusy(true);
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;

    try {
      const result = await commitChangeCsvImport(
        access,
        requestIdRef.current,
        preview.sourceName,
        csvText,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      const dupWord = result.duplicateCount === 1 ? "duplicate" : "duplicates";
      const changeWord = result.createdCount === 1 ? "change" : "changes";
      const message = result.createdCount === 0
        ? `No new changes imported (${result.duplicateCount} ${dupWord} skipped).`
        : result.duplicateCount > 0
          ? `${result.createdCount} ${changeWord} imported from ${result.sourceName} (${result.duplicateCount} ${dupWord} skipped).`
          : `${result.createdCount} ${changeWord} imported from ${result.sourceName}.`;
      onImported(result, message);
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
      setErrorText(
        changeErrorMessage(failure, "Could not import the changes. Try again.", CSV_IMPORT_ERROR_OVERRIDES),
      );
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  const importDisabledReason = hasInvalidRows
    ? "Fix invalid rows before importing."
    : allDuplicates
      ? "All rows have already been imported."
      : hasNoNewRows
        ? "No new rows to import."
        : undefined;

  return (
    <FormDrawer
      title="Import changes from CSV"
      subtitle={preview
        ? "Step 2 of 2 · Review parsed rows before importing into the register."
        : "Step 1 of 2 · Upload or paste a CSV from your ticketing system to preview rows first."}
      size="wide"
      onClose={onClose}
      onSubmit={() => {
        if (preview) void runImport();
        else void runPreview();
      }}
      submitLabel={preview ? "Import changes" : "Preview import"}
      isSubmitting={busy}
      isSubmitDisabled={busy || readingFile || hasInvalidRows || hasNoNewRows}
      disabledReason={importDisabledReason}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
      secondaryActions={preview ? (
        <Button
          type="button"
          label="Back"
          variant="secondary"
          isDisabled={busy}
          onClick={() => {
            setPreview(null);
            setErrorText("");
            requestIdRef.current = createRequestId();
          }}
        />
      ) : undefined}
    >
      {!preview ? (
        <>
          <TextInput
            label="Source name"
            description="External ticketing or change system, such as Jira or ServiceNow."
            value={sourceName}
            hasAutoFocus
            isDisabled={busy}
            onChange={(next) => {
              setSourceName(next);
              setSourceNameTouched(true);
              setProblem((current) => (current?.field === "sourceName" ? null : current));
              requestIdRef.current = createRequestId();
            }}
            onBlur={() => {
              if (!sourceNameTouched && problem?.field !== "sourceName") return;
              const next = validateSourceName(sourceName);
              if (next) setProblem((current) => current ?? next);
            }}
            status={fieldStatus(problem, "sourceName")}
          />

          <SegmentedControl
            label="CSV input method"
            value={mode}
            isDisabled={busy}
            onChange={(next) => {
              setMode(next === "paste" ? "paste" : "upload");
              setProblem((current) => (current?.field === "csv" ? null : current));
            }}
          >
            <SegmentedControlItem value="upload" label="Upload CSV file" />
            <SegmentedControlItem value="paste" label="Paste CSV text" />
          </SegmentedControl>

          {mode === "upload" ? (
            <FileInput
              label="CSV file"
              accept=".csv,text/csv"
              description="UTF-8 CSV with a header row, up to 2 MiB."
              value={file}
              isDisabled={busy}
              onChange={handleFileChange}
              status={fieldStatus(problem, "csv")}
            />
          ) : (
            <TextArea
              label="CSV content"
              description="Include a header row followed by change rows, up to 2 MiB."
              rows={8}
              value={csvText}
              isDisabled={busy}
              onChange={(next) => {
                setCsvText(next);
                setFile(null);
                setProblem((current) => (current?.field === "csv" ? null : current));
                requestIdRef.current = createRequestId();
              }}
              onBlur={() => {
                if (csvText !== "") {
                  const next = validateCsvInput();
                  if (next) setProblem((current) => current ?? next);
                }
              }}
              status={fieldStatus(problem, "csv")}
            />
          )}

          <Collapsible
            defaultIsOpen={false}
            trigger={<Text as="span" type="label">Expected CSV columns</Text>}
          >
            <TightStack>
              <Text color="secondary">
                Required columns: title, category, change_type (standard, normal, or emergency).
              </Text>
              <Text color="secondary">
                Optional columns: external_ref, description, system, planned_at, actual_at, approved_at, outcome (successful, rolled_back, failed), risk_impact_note, testing_note, rollback_plan, linked_ticket_ref.
              </Text>
              <Text color="secondary">
                Re-importing the same CSV matches existing records by source and external reference (or normalized fields) and skips duplicates without creating copies.
              </Text>
              <Actions align="start">
                <Button
                  type="button"
                  label="Download CSV template"
                  variant="secondary"
                  isDisabled={busy}
                  onClick={downloadTemplateCsv}
                />
              </Actions>
            </TightStack>
          </Collapsible>
        </>
      ) : (
        <ContentStack>
          {hasInvalidRows && (
            <Banner
              status="warning"
              role="alert"
              title="Some rows cannot be imported"
              description="Review the row errors below, go back to fix them in the CSV, and preview again."
            />
          )}

          {allDuplicates && (
            <Banner
              status="warning"
              title="All rows have already been imported"
              description="Re-importing this CSV will skip every duplicate row and create no new change records."
            />
          )}

          <Facts placement="page">
            <MetadataListItem label="Source">{preview.sourceName}</MetadataListItem>
            <MetadataListItem label="Total rows">{preview.summary.totalRows}</MetadataListItem>
            <MetadataListItem label="New">{preview.summary.newCount}</MetadataListItem>
            <MetadataListItem label="Duplicates">{preview.summary.duplicateCount}</MetadataListItem>
            <MetadataListItem label="Invalid">{preview.summary.invalidCount}</MetadataListItem>
          </Facts>

          {previewRows.length === 0 ? (
            <Text color="secondary">No rows were parsed from this CSV.</Text>
          ) : (
            <RegisterTable
              kind="log"
              aria-label="CSV import preview"
              data={previewRows}
              idKey="id"
              columns={desktopColumns}
              narrowColumns={narrowColumns}
              verticalAlign="middle"
            />
          )}
        </ContentStack>
      )}
    </FormDrawer>
  );
}

export default ChangeCsvImportDrawer;
