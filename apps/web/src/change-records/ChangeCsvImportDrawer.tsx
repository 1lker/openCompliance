import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { FileInput } from "@astryxdesign/core/FileInput";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { Fact } from "../ui/Fact";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { StatusMark } from "../ui/status/StatusMark";
import {
  CHANGE_CATEGORY_SHORT_LABELS,
  CHANGE_SOURCE_NAME_MAX,
  CHANGE_TYPE_LABELS,
} from "./constants";
import {
  ChangeApiError,
  ChangeScopeError,
  commitChangeCsvImport,
  newChangeRequestId,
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

const MAX_CSV_BYTES = 2 * 1024 * 1024;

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

function errorMessageForCode(error: ChangeApiError, stage: "preview" | "commit"): string {
  if (error.status === 413 || error.code === "import_too_large") {
    return "The CSV exceeds the server import size limit (2 MiB). Split it into smaller files.";
  }
  switch (error.code) {
    case "empty_csv":
      return "The CSV contains no data rows to import.";
    case "csv_has_invalid_rows":
      return "Fix the invalid rows shown in the preview before importing.";
    case "request_id_reused":
      return "This import request could not be reused. Try importing again.";
    default:
      return error.message || (
        stage === "preview"
          ? "Could not preview the CSV import. Check the columns and try again."
          : "Could not import the changes. Try again."
      );
  }
}

function PreviewRowStatus({ status }: { status: CsvImportPreviewRow["status"] }) {
  switch (status) {
    case "new":
      return <StatusMark form="on" label="New" />;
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
  const [sourceName, setSourceName] = useState("");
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
  const requestIdRef = useRef(newChangeRequestId());
  const controllerRef = useRef<AbortController | null>(null);
  const fileReadSeqRef = useRef(0);

  useEffect(() => {
    if (!isOpen) {
      controllerRef.current?.abort();
      return;
    }
    setSourceName("");
    setMode("upload");
    setFile(null);
    setCsvText("");
    setReadingFile(false);
    setPreview(null);
    setProblem(null);
    setErrorText("");
    setBusy(false);
    requestIdRef.current = newChangeRequestId();
  }, [isOpen]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  const narrow = useIsNarrow();
  const serverError = useServerError(errorText, problem);
  const isDirty = sourceName !== "" || csvText !== "" || file !== null || preview !== null;

  const previewRows: PreviewTableRow[] = useMemo(
    () => (preview?.rows ?? []).map((row) => ({ ...row, id: String(row.rowNumber) })),
    [preview],
  );

  const columns: TableColumn<PreviewTableRow>[] = useMemo(() => {
    const detailText = (row: PreviewTableRow) => (
      row.status === "invalid"
        ? (row.error ?? "Invalid row")
        : row.status === "duplicate"
          ? "Already imported; will be skipped"
          : "Will be imported"
    );

    if (narrow) {
      return [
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
              <VStack gap={1}>
                <Text dir="auto">Row {row.rowNumber} · {row.title || "Untitled row"}</Text>
                {meta.length > 0 && (
                  <Text type="supporting" color="secondary" className="oc-facts-line" dir="auto">
                    {meta.map((item, idx) => <Fact key={idx}>{item}</Fact>)}
                  </Text>
                )}
                <HStack gap={2} wrap="wrap" vAlign="center">
                  <PreviewRowStatus status={row.status} />
                  <Text type="supporting" color="secondary" dir="auto">{detailText(row)}</Text>
                </HStack>
              </VStack>
            );
          },
        },
      ];
    }

    return [
      {
        key: "rowNumber",
        header: "Row",
        width: proportional(0.6),
        renderCell: (row) => <Text type="supporting" hasTabularNumbers>{row.rowNumber}</Text>,
      },
      {
        key: "title",
        header: "Change",
        width: proportional(3),
        renderCell: (row) => {
          const meta = [
            row.externalRef,
            row.changeType ? CHANGE_TYPE_LABELS[row.changeType] : null,
            row.category ? CHANGE_CATEGORY_SHORT_LABELS[row.category] : null,
            row.systemName,
          ].filter(Boolean).join(" · ");
          return (
            <VStack gap={0.5}>
              <Text dir="auto">{row.title || "Untitled row"}</Text>
              {meta && <Text type="supporting" color="secondary" dir="auto">{meta}</Text>}
            </VStack>
          );
        },
      },
      {
        key: "status",
        header: "Status",
        width: proportional(1.1),
        renderCell: (row) => <PreviewRowStatus status={row.status} />,
      },
      {
        key: "detail",
        header: "Details",
        width: proportional(2),
        renderCell: (row) => (
          <Text type="supporting" color="secondary" dir="auto">{detailText(row)}</Text>
        ),
      },
    ];
  }, [narrow]);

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
    requestIdRef.current = newChangeRequestId();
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
      requestIdRef.current = newChangeRequestId();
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
      if (failure instanceof ChangeApiError) {
        setErrorText(errorMessageForCode(failure, "preview"));
      } else {
        setErrorText("Could not preview the CSV import. Try again.");
      }
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  async function runImport() {
    if (busy || !preview || preview.summary.invalidCount > 0) return;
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
      requestIdRef.current = newChangeRequestId();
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
      if (failure instanceof ChangeApiError) {
        if (failure.code === "request_id_reused") {
          requestIdRef.current = newChangeRequestId();
        }
        setErrorText(errorMessageForCode(failure, "commit"));
      } else {
        setErrorText("Could not import the changes. Try again.");
      }
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  const hasInvalidRows = Boolean(preview && preview.summary.invalidCount > 0);
  const allDuplicates = Boolean(
    preview && preview.summary.invalidCount === 0 && preview.summary.newCount === 0 && preview.summary.duplicateCount > 0,
  );

  return (
    <FormDrawer
      isOpen={isOpen}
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
      isSubmitDisabled={busy || readingFile || hasInvalidRows}
      disabledReason={hasInvalidRows ? "Fix invalid rows before importing." : undefined}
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
            requestIdRef.current = newChangeRequestId();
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
              setProblem((current) => (current?.field === "sourceName" ? null : current));
              requestIdRef.current = newChangeRequestId();
            }}
            onBlur={() => {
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
                requestIdRef.current = newChangeRequestId();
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
            <VStack gap={2}>
              <Text type="supporting" color="secondary">
                Required columns: title, category, change_type (standard, normal, or emergency).
              </Text>
              <Text type="supporting" color="secondary">
                Optional columns: external_ref, description, system, planned_at, actual_at, approved_at, outcome (successful, rolled_back, failed), risk_impact_note, testing_note, rollback_plan, linked_ticket_ref.
              </Text>
              <Text type="supporting" color="secondary">
                Re-importing the same CSV matches existing records by source and external reference (or normalized fields) and skips duplicates without creating copies.
              </Text>
              <HStack>
                <Button
                  type="button"
                  label="Download CSV template"
                  variant="secondary"
                  isDisabled={busy}
                  onClick={downloadTemplateCsv}
                />
              </HStack>
            </VStack>
          </Collapsible>
        </>
      ) : (
        <VStack gap={4}>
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

          <MetadataList orientation="horizontal" columns="multi">
            <MetadataListItem label="Source">{preview.sourceName}</MetadataListItem>
            <MetadataListItem label="Total rows">{preview.summary.totalRows}</MetadataListItem>
            <MetadataListItem label="New">{preview.summary.newCount}</MetadataListItem>
            <MetadataListItem label="Duplicates">{preview.summary.duplicateCount}</MetadataListItem>
            <MetadataListItem label="Invalid">{preview.summary.invalidCount}</MetadataListItem>
          </MetadataList>

          {previewRows.length === 0 ? (
            <Text type="supporting" color="secondary">No rows were parsed from this CSV.</Text>
          ) : (
            <Table
              aria-label="CSV import preview"
              data={previewRows}
              idKey="id"
              columns={columns}
              density="compact"
              dividers="rows"
              hasHover
              verticalAlign="middle"
            />
          )}
        </VStack>
      )}
    </FormDrawer>
  );
}

export default ChangeCsvImportDrawer;
