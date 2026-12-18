import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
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
  FoldedRows,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { StatusMark } from "../ui/status/StatusMark";
import {
  CHANGE_ACTION_NOT_FOUND_KEYS,
  CHANGE_CATEGORIES,
  CHANGE_CATEGORY_SHORT_LABEL_KEYS,
  CHANGE_SOURCE_NAME_MAX,
  CHANGE_TYPE_LABEL_KEYS,
} from "./constants";
import {
  ChangeApiError,
  ChangeScopeError,
  changeErrorKey,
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
  import_too_large: "changes.csvOverLimit",
  not_found: CHANGE_ACTION_NOT_FOUND_KEYS.csvPreview,
};

const CSV_IMPORT_ERROR_OVERRIDES: Readonly<Record<string, string>> = {
  import_too_large: "changes.csvOverLimit",
  request_id_reused: "changes.importReused",
  not_found: CHANGE_ACTION_NOT_FOUND_KEYS.csvImport,
};

function PreviewRowStatus({ status }: { status: CsvImportPreviewRow["status"] }) {
  const { t } = useTranslation("security-operations");
  switch (status) {
    case "new":
      return <StatusMark form="done" label={t("changes.new")} />;
    case "duplicate":
      return <StatusMark form="plain" label={t("changes.duplicate")} />;
    case "invalid":
      return <StatusMark form="attention" label={t("changes.invalid")} />;
  }
}

function downloadTemplateCsv() {
  const quoted = (key: string) => `"${translate(key).replaceAll('"', '""')}"`;
  const row = [
    quoted("changes.templateTitle"), "idp-and-sso-policies", "normal", "CHG-1001",
    quoted("changes.templateDescription"), quoted("changes.templateSystem"),
    "2026-12-05T10:00:00Z", "2026-12-05T10:15:00Z", "2026-12-04T16:00:00Z", "successful",
    quoted("changes.templateImpact"), quoted("changes.templateTesting"), quoted("changes.templateRollback"), "OPS-1001",
  ];
  const csv = [
    "title,category,change_type,external_ref,description,system,planned_at,actual_at,approved_at,outcome,risk_impact_note,testing_note,rollback_plan,linked_ticket_ref",
    row.join(","),
    "",
  ].join("\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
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
function csvRowError(message: string): string {
  if (message === "title is required") return translate("changes.titleRequiredCsv");
  const invalid = /^(unknown|invalid) (\w+) '([\s\S]*)'$/.exec(message);
  if (invalid) {
    return translate(invalid[1] === "unknown" ? "changes.csvUnknown" : "changes.csvInvalid", {
      field: invalid[2],
      value: invalid[3],
    });
  }
  const fieldError = /^(\w+) (?:contains invalid characters|exceeds (\d+) characters)$/.exec(message);
  if (fieldError) {
    const field = message.charAt(0).toUpperCase() + fieldError[1]!.slice(1);
    return fieldError[2]
      ? translate("changes.csvTooLong", { field, limit: formatInlineCount(Number(fieldError[2])) })
      : translate("changes.csvInvalidChars", { field });
  }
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
  const { t } = useTranslation("security-operations");
  const [sourceName, setSourceName] = useState("");
  const [sourceNameTouched, setSourceNameTouched] = useState(false);
  const [mode, setMode] = useState<InputMode>("upload");
  const [file, setFile] = useState<File | null>(null);
  const [csvText, setCsvText] = useState("");
  const [readingFile, setReadingFile] = useState(false);
  const [preview, setPreview] = useState<CsvImportPreviewResult | null>(null);
  const [problemKey, setProblem] = useState<FieldProblem<CsvField> | null>(null);
  const [errorKey, setErrorKey] = useState("");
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

  const problem = problemKey && {
    field: problemKey.field,
    message: t(problemKey.message, { limit: formatInlineCount(CHANGE_SOURCE_NAME_MAX) }),
  };
  const serverError = useServerError(errorKey ? t(errorKey) : "", problem);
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
        ? (row.error ? csvRowError(row.error) : t("changes.invalidRow"))
        : row.status === "duplicate"
          ? t("changes.alreadyImported")
          : t("changes.willImport")
    );

    const narrowCols: TableColumn<PreviewTableRow>[] = [
      {
        key: "change",
        header: t("changes.parsedRows"),
        width: proportional(1),
        renderCell: (row) => {
          const meta = [
            row.externalRef,
            row.changeType ? t(CHANGE_TYPE_LABEL_KEYS[row.changeType]) : null,
            row.category ? t(CHANGE_CATEGORY_SHORT_LABEL_KEYS[row.category]) : null,
            row.systemName,
          ].filter((part): part is string => Boolean(part));
          return (
            <ItemLines>
              <Text dir="auto">{t("changes.csvRowTitle", { number: formatInlineCount(row.rowNumber), title: row.title || t("changes.untitledRow") })}</Text>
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
        header: t("changes.change"),
        width: proportional(2),
        renderCell: (row) => {
          const meta = [
            t("changes.csvRow", { number: formatInlineCount(row.rowNumber) }),
            row.externalRef,
            row.changeType ? t(CHANGE_TYPE_LABEL_KEYS[row.changeType]) : null,
            row.category ? t(CHANGE_CATEGORY_SHORT_LABEL_KEYS[row.category]) : null,
            row.systemName,
          ].filter(Boolean).join(" · ");
          return (
            <ItemLines>
              <Text dir="auto">{row.title || t("changes.untitledRow")}</Text>
              {meta && <Text type="supporting" color="secondary" dir="auto">{meta}</Text>}
            </ItemLines>
          );
        },
      },
      {
        key: "status",
        header: t("changes.status"),
        renderCell: (row) => <PreviewRowStatus status={row.status} />,
      },
      {
        key: "detail",
        header: t("changes.details"),
        renderCell: (row) => (
          <Text type="supporting" color="secondary" dir="auto">{detailText(row)}</Text>
        ),
      },
    ];

    return { desktopColumns: desktopCols, narrowColumns: narrowCols };
  }, [t]);

  function validateSourceName(value: string): FieldProblem<CsvField> | null {
    const trimmed = value.trim();
    if (!trimmed) return { field: "sourceName", message: "changes.sourceRequired" };
    if ([...trimmed].length > CHANGE_SOURCE_NAME_MAX) {
      return { field: "sourceName", message: "changes.maxCharacters" };
    }
    return null;
  }

  function validateCsvInput(): FieldProblem<CsvField> | null {
    if (mode === "upload") {
      if (!file && !csvText.trim()) return { field: "csv", message: "changes.fileRequired" };
      if (file && file.size === 0) return { field: "csv", message: "changes.emptyFile" };
      if (file && file.size > MAX_CSV_BYTES) return { field: "csv", message: "changes.fileTooLarge" };
    }
    if (!csvText.trim()) return { field: "csv", message: "changes.pasteRequired" };
    if (new TextEncoder().encode(csvText).length > MAX_CSV_BYTES) {
      return { field: "csv", message: "changes.contentTooLarge" };
    }
    return null;
  }

  function handleFileChange(next: File | File[] | null) {
    const chosen = Array.isArray(next) ? next[0] ?? null : next;
    setFile(chosen);
    setPreview(null);
    setErrorKey("");
    requestIdRef.current = createRequestId();
    if (!chosen) {
      setCsvText("");
      return;
    }
    if (chosen.size === 0) {
      setCsvText("");
      setProblem({ field: "csv", message: "changes.emptyFile" });
      return;
    }
    if (chosen.size > MAX_CSV_BYTES) {
      setCsvText("");
      setProblem({ field: "csv", message: "changes.fileTooLarge" });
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
        setProblem({ field: "csv", message: "changes.fileReadFailed" });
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
    setErrorKey("");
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
      setErrorKey(
        changeErrorKey(
          failure,
          "changes.previewFailed",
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
    setErrorKey("");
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
      const skipped = t("changes.duplicatesSkipped", {
        count: result.duplicateCount,
        value: formatInlineCount(result.duplicateCount),
      });
      const imported = {
        count: result.createdCount,
        value: formatInlineCount(result.createdCount),
        source: result.sourceName,
      };
      const message = result.createdCount === 0
        ? t("changes.noneImported", { skipped })
        : result.duplicateCount > 0
          ? t("changes.importedWithDuplicates", { ...imported, skipped })
          : t("changes.importedFrom", imported);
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
      setErrorKey(
        changeErrorKey(failure, "changes.importFailed", CSV_IMPORT_ERROR_OVERRIDES),
      );
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  const importDisabledReason = hasInvalidRows
    ? t("changes.fixInvalidRows")
    : allDuplicates
      ? t("changes.allImported")
      : hasNoNewRows
        ? t("changes.noNewRows")
        : undefined;

  return (
    <FormDrawer
      title={t("changes.importTitle")}
      subtitle={preview ? t("changes.reviewStep") : t("changes.sourceStep")}
      size="wide"
      stepKey={preview ? "preview" : "upload"}
      onClose={onClose}
      onSubmit={() => {
        if (preview) void runImport();
        else void runPreview();
      }}
      submitLabel={preview ? t("changes.importChanges") : t("changes.previewImport")}
      isSubmitting={busy}
      isSubmitDisabled={busy || readingFile || hasInvalidRows || hasNoNewRows}
      disabledReason={importDisabledReason}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
      onBack={preview ? () => {
        setPreview(null);
        setErrorKey("");
        requestIdRef.current = createRequestId();
      } : undefined}
      isBackDisabled={preview ? busy : undefined}
    >
      {!preview ? (
        <FormSection title={t("changes.sourceAndFile")}>
          <TextInput
            label={t("changes.sourceName")}
            labelTooltip={t("changes.sourceHelp")}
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
            label={t("changes.inputMethod")}
            value={mode}
            isDisabled={busy}
            onChange={(next) => {
              setMode(next === "paste" ? "paste" : "upload");
              setProblem((current) => (current?.field === "csv" ? null : current));
            }}
          >
            <SegmentedControlItem value="upload" label={t("changes.uploadCsv")} />
            <SegmentedControlItem value="paste" label={t("changes.pasteCsv")} />
          </SegmentedControl>

          {mode === "upload" ? (
            <FileInput
              label={t("changes.csvFile")}
              accept=".csv,text/csv"
              labelTooltip={t("changes.csvFileHelp")}
              value={file}
              isDisabled={busy}
              onChange={handleFileChange}
              status={fieldStatus(problem, "csv")}
            />
          ) : (
            <TextArea
              label={t("changes.csvContent")}
              labelTooltip={t("changes.csvContentHelp")}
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

          <FoldedRows label={t("changes.expectedColumns")}>
            <TightStack>
              <Text color="secondary">
                {t("changes.requiredColumns", { categories: CHANGE_CATEGORIES.join(", ") })}
              </Text>
              <Text color="secondary">
                {t("changes.optionalColumns")}
              </Text>
              <Text color="secondary">
                {t("changes.duplicateHelp")}
              </Text>
              <Actions align="start">
                <Button
                  type="button"
                  label={t("changes.downloadTemplate")}
                  variant="secondary"
                  isDisabled={busy}
                  onClick={downloadTemplateCsv}
                />
              </Actions>
            </TightStack>
          </FoldedRows>
        </FormSection>
      ) : (
        <ContentStack>
          {hasInvalidRows && (
            <Banner
              status="warning"
              role="alert"
              title={t("changes.invalidRows")}
              description={t("changes.invalidRowsHelp")}
            />
          )}

          {allDuplicates && (
            <Banner
              status="warning"
              title={t("changes.allImportedTitle")}
              description={t("changes.allImportedHelp")}
            />
          )}

          <FormSection title={t("vulnerabilities.summary")}>
          <Facts placement="page">
            <MetadataListItem label={t("changes.source")}>{preview.sourceName}</MetadataListItem>
            <MetadataListItem label={t("changes.totalRows")}>{formatInlineCount(preview.summary.totalRows)}</MetadataListItem>
            <MetadataListItem label={t("changes.new")}>{formatInlineCount(preview.summary.newCount)}</MetadataListItem>
            <MetadataListItem label={t("changes.duplicates")}>{formatInlineCount(preview.summary.duplicateCount)}</MetadataListItem>
            <MetadataListItem label={t("changes.invalid")}>{formatInlineCount(preview.summary.invalidCount)}</MetadataListItem>
          </Facts>
          </FormSection>

          <FormSection title={t("changes.rows")}>
          {previewRows.length === 0 ? (
            <Text color="secondary">{t("changes.noParsedRows")}</Text>
          ) : (
            <RegisterTable
              kind="log"
              aria-label={t("changes.csvPreview")}
              data={previewRows}
              idKey="id"
              columns={desktopColumns}
              narrowColumns={narrowColumns}
              verticalAlign="middle"
            />
          )}
          </FormSection>
        </ContentStack>
      )}
    </FormDrawer>
  );
}

export default ChangeCsvImportDrawer;
