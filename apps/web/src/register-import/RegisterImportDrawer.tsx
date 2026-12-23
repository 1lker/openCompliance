import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { i18n } from "../i18n";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { CONTROL_IMPORT_MAX_BYTES } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { aYearFromToday } from "../shared/reviewDates";
import { DateField, toDateValue } from "../ui/DateField";
import { fieldStatus, useActionToast, useServerError, type FieldProblem } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { Actions, DividerRows, FoldedRows, InlineFact, InlineFacts, ItemLines, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personName } from "../ui/personName";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { Notice } from "../ui/states/Notice";
import { downloadTemplate, headerOf, registerFormats, translate, type ImportInput, type ImportRegister } from "./registers";
import {
  applyImport,
  previewImport,
  type ImportFileProblem,
  type ImportIssue,
  type ImportPreview,
  type ImportRow,
} from "./transport";
import { VENDOR_OWNER } from "../shared/ownerEligibility";

/** Rows each group of the review lists before "Show all". */
const ROWS_SHOWN = 8;
const MAX_FILE_MIB = Math.round(CONTROL_IMPORT_MAX_BYTES / (1024 * 1024));

type Field = "file" | "owner" | "review";

function oneOf(values: readonly string[]): string {
  return new Intl.ListFormat(i18n.language, { type: "disjunction" }).format(values);
}

function allOf(values: readonly string[]): string {
  return new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(values);
}

function countText(value?: number | null): string | undefined {
  return typeof value === "number" ? formatCount(value) : undefined;
}

/** Which wording of an issue fits: a record may have no owner, and a person is found by address. */
function issueContext(register: ImportRegister, issue: ImportIssue, owner?: string): string | undefined {
  if (issue.code.startsWith("owner_") && !owner) return "none";
  return issue.code === "repeated_in_file" && register === "people" ? "people" : undefined;
}

function issueText(register: ImportRegister, issue: ImportIssue, owner?: string): string {
  return translate(`issue.${issue.code}`, {
    column: issue.column,
    value: issue.value,
    // The key stands in for a column that the file does not have.
    other: issue.other ? headerOf(register, issue.other) : undefined,
    limit: countText(issue.limit),
    line: countText(issue.line),
    allowed: oneOf((issue.allowed ?? []).map((word) => word.replaceAll("_", " "))),
    context: issueContext(register, issue, owner),
    owner,
  });
}

function fileProblemText(register: ImportRegister, problem: ImportFileProblem): string {
  return translate(`file.${problem.code}`, {
    count: problem.columns.length,
    columns: allOf(problem.columns.map((key) => headerOf(register, key))),
    line: countText(problem.line),
    limit: countText(problem.limit),
  });
}

/** The file's text, or null when it is not UTF-8: a guess at another encoding would save broken names. */
async function readText(file: File): Promise<string | null> {
  const bytes = await file.arrayBuffer();
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** What each column of the file holds, folded under the file field. */
function ColumnHelp({ register }: { register: ImportRegister }) {
  const { t } = useTranslation("register-import");
  return (
    <FoldedRows label={t("columns")}>
      <DividerRows kind="log" aria-label={t("columns")}>
        {registerFormats[register].columns.map((column) => (
          <ItemLines
            key={column.header}
            lead={column.header}
            supporting={(
              <InlineFacts>
                <InlineFact>{column.required ? t("required") : t("optional")}</InlineFact>
                {column.values && <InlineFact>{oneOf(column.values)}</InlineFact>}
                {column.kind && <InlineFact>{t(`cell.${column.kind}`)}</InlineFact>}
                {column.header === "Owner" && <InlineFact>{t("cell.owner")}</InlineFact>}
                {column.header === "Scope" && <InlineFact>{t("cell.scope")}</InlineFact>}
              </InlineFacts>
            )}
          />
        ))}
      </DividerRows>
    </FoldedRows>
  );
}

/** One group of the review: its rows in the file's order, the first few until the member asks for all. */
function ReviewRows({ register, title, description, rows }: { register: ImportRegister; title: string; description?: string; rows: readonly ImportRow[] }) {
  const { t } = useTranslation("register-import");
  const [showsAll, setShowsAll] = useState(false);
  if (rows.length === 0) return null;
  const shown = showsAll ? rows : rows.slice(0, ROWS_SHOWN);
  return (
    <FormSection title={title} count={rows.length} description={description} isDescriptionShown>
      <DividerRows kind="log" aria-label={title}>
        {shown.map((row) => {
          const owner = row.owner ? personName(row.owner) : undefined;
          const issues = row.outcome === "problem" ? row.problems : row.notes;
          return (
            <ItemLines
              key={row.line}
              lead={row.name ?? t("unnamed")}
              supporting={(
                <InlineFacts>
                  <InlineFact>{t("line", { line: formatCount(row.line) })}</InlineFact>
                  {row.email && <InlineFact>{row.email}</InlineFact>}
                  {owner && <InlineFact>{owner}</InlineFact>}
                  {row.existing && row.existing.name.toLowerCase() !== row.name?.toLowerCase() && (
                    <InlineFact>{t("nowCalled", { name: row.existing.name, context: register === "people" ? "people" : undefined })}</InlineFact>
                  )}
                </InlineFacts>
              )}
              body={issues.length > 0 && (
                <TightStack>
                  {issues.map((issue, index) => <Text key={index}>{issueText(register, issue, owner)}</Text>)}
                </TightStack>
              )}
            />
          );
        })}
      </DividerRows>
      {shown.length < rows.length && (
        <Actions align="start">
          <Button type="button" variant="secondary" label={t("showAll", { number: formatCount(rows.length) })}
            onClick={() => setShowsAll(true)} />
        </Actions>
      )}
    </FormSection>
  );
}

type RegisterImportDrawerProps = {
  access: WorkspaceAccess;
  register: ImportRegister;
  isOpen: boolean;
  onClose: () => void;
  /** Records were added, or may have been when the answer was lost: the screen reads its list again. */
  onChanged: () => void;
  /** The import finished: the screen can show where the new records are. */
  onImported?: () => void;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * Imports a register's records from a CSV file (DESIGN.md pattern 2, create and edit forms, in a `FormDrawer`): the
 * file and what fills its gaps, then a review that names each problem by line. Only the review's button saves, it
 * only adds, and a record that is already there is shown and left as it is.
 */
export function RegisterImportDrawer({ isOpen, ...props }: RegisterImportDrawerProps) {
  return (
    <OverlayPresence value={isOpen}>
      <ImportDrawer {...props} />
    </OverlayPresence>
  );
}

function ImportDrawer({ access, register, onClose, onChanged, onImported, onAccessChange }: Omit<RegisterImportDrawerProps, "isOpen">) {
  const { t } = useTranslation("register-import");
  const toast = useActionToast();
  const [file, setFile] = useState<File | null>(null);
  const [owner, setOwner] = useState(access.memberId);
  const [reviewOn, setReviewOn] = useState<string | null>(aYearFromToday);
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const [error, setError] = useState("");
  const [review, setReview] = useState<{ input: ImportInput; preview: ImportPreview; hasChanged: boolean } | null>(null);
  const requestId = useRef("");
  const serverError = useServerError(error, problem);
  const hasOwner = register !== "people";
  const ownerIsOptional = register === "assets";

  /** Shows the failure, and says whether the request may still have reached the register. */
  function failed(failure: unknown, message: string): boolean {
    if (isAuthError(failure)) onAccessChange(failure);
    else if (failure instanceof ControlScopeError) onAccessChange();
    else if (apiErrorCode(failure) === "import_too_large") {
      setReview(null);
      // The server measures the request, in which quotes and line breaks take more room than in the file.
      setProblem({ field: "file", message: t("file.refusedSize") });
    } else {
      setError(message);
      return true;
    }
    return false;
  }

  const check = useMutation({
    mutationFn: ({ input }: { input: ImportInput; hasChanged: boolean }) => previewImport(input),
    onSuccess: (preview, { input, hasChanged }) => {
      if (preview.fileProblem) {
        setReview(null);
        setProblem({ field: "file", message: fileProblemText(register, preview.fileProblem) });
        return;
      }
      // One ID for everything sent from this review, so a retry after a lost answer adds nothing twice.
      requestId.current = createRequestId();
      setReview({ input, preview, hasChanged });
    },
    onError: (failure) => failed(failure, t("checkFailed")),
  });

  const add = useMutation({
    mutationFn: ({ input, preview }: { input: ImportInput; preview: ImportPreview }) => (
      applyImport(input, preview.digest, requestId.current)
    ),
    onSuccess: (created) => {
      toast.done(t(`done.${register}`, { count: created, number: formatCount(created) }));
      onChanged();
      onImported?.();
      onClose();
    },
    onError: (failure, { input }) => {
      // The register or the team changed since the check: show what the import would do now.
      if (apiErrorCode(failure) === "import_preview_changed") check.mutate({ input, hasChanged: true });
      // The answer may be all that was lost, so the list behind the drawer is read again too.
      else if (failed(failure, t(`addFailed.${register}`))) onChanged();
    },
  });
  const busy = check.isPending || add.isPending;

  function chooseFile(next: File | File[] | null) {
    const chosen = Array.isArray(next) ? next[0] ?? null : next;
    setFile(chosen);
    setError("");
    setProblem(chosen && chosen.size > CONTROL_IMPORT_MAX_BYTES
      ? { field: "file", message: t("file.tooLarge", { limit: formatCount(MAX_FILE_MIB) }) }
      : null);
  }

  async function submit() {
    if (busy) return;
    setError("");
    serverError.submitted();
    if (review) {
      add.mutate(review);
      return;
    }
    if (!file) return setProblem({ field: "file", message: t("file.missing") });
    if (file.size > CONTROL_IMPORT_MAX_BYTES) return;
    if (hasOwner && !owner && !ownerIsOptional) return setProblem({ field: "owner", message: t("ownerMissing") });
    if (!reviewOn && register === "assets") return setProblem({ field: "review", message: t("reviewMissing") });
    const csv = await readText(file).catch(() => null);
    if (csv === null) return setProblem({ field: "file", message: t("file.unreadable") });
    setProblem(null);
    check.mutate({
      input: {
        access,
        register,
        csv,
        defaultOwnerMemberId: hasOwner && owner ? owner : null,
        defaultReviewDueOn: register === "assets" ? reviewOn : null,
      },
      hasChanged: false,
    });
  }

  const rows = review?.preview.rows ?? [];
  const added = rows.filter((row) => row.outcome === "new");
  const unused = review?.preview.unusedColumns ?? [];
  return (
    <FormDrawer
      title={t(`title.${register}`)}
      subtitle={review ? t("step.review", { name: file?.name }) : t("step.file")}
      size="wide"
      stepKey={review ? "review" : "file"}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={review
        ? added.length > 0 ? t(`add.${register}`, { count: added.length, number: formatCount(added.length) }) : t("addNone")
        : t("check")}
      isSubmitting={busy}
      isDirty={file !== null}
      isSubmitDisabled={busy || (review !== null && added.length === 0)}
      disabledReason={review && added.length === 0 ? t("nothingNew") : undefined}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      onBack={review ? () => {
        setReview(null);
        setError("");
      } : undefined}
      isBackDisabled={review ? busy : undefined}
    >
      {review ? (
        <>
          {review.hasChanged ? (
            <Notice status="warning" title={t("changed")} description={t("changedHelp")} />
          ) : unused.length > 0 && (
            <Notice status="info" title={t("unused", { count: unused.length, columns: allOf(unused) })} />
          )}
          <ReviewRows register={register} title={t("toCorrect")} description={t("toCorrectHelp")}
            rows={rows.filter((row) => row.outcome === "problem")} />
          <ReviewRows register={register} title={t("toAdd")} description={register === "vendors" ? t("vendorsHelp") : undefined} rows={added} />
          <ReviewRows register={register} title={t("existing", { context: register === "people" ? "people" : undefined })} description={t("existingHelp", { context: register === "people" ? "people" : undefined })}
            rows={rows.filter((row) => row.outcome === "existing")} />
        </>
      ) : (
        <>
          <FormSection
            title={t("fileTitle")}
            actions={<Button type="button" variant="secondary" label={t("template")} onClick={() => downloadTemplate(register)} />}
          >
            <FileInput
              label={t("fileLabel")}
              isLabelHidden
              mode="dropzone"
              placeholder={t("filePlaceholder")}
              accept=".csv,text/csv"
              value={file}
              isDisabled={busy}
              onChange={chooseFile}
              status={fieldStatus(problem, "file")}
            />
            <ColumnHelp register={register} />
          </FormSection>
          {hasOwner && (
            <FormSection title={t("gapsTitle")}>
              <PersonPicker
                access={access}
                role="operator"
                {...(register === "vendors" ? VENDOR_OWNER : {})}
                label={t("owner")}
                value={owner}
                isOptional={ownerIsOptional}
                isDisabled={busy}
                onAuthFailure={onAccessChange}
                onChange={(next: string) => {
                  setOwner(next);
                  setProblem((current) => (current?.field === "owner" ? null : current));
                }}
                status={fieldStatus(problem, "owner")}
              />
              {register === "assets" && (
                <DateField label={t("reviewOn")} value={toDateValue(reviewOn ?? "")} isRequired isDisabled={busy}
                  onChange={(value) => {
                    setReviewOn(value ?? null);
                    setProblem((current) => (current?.field === "review" ? null : current));
                  }}
                  status={fieldStatus(problem, "review")} />
              )}
            </FormSection>
          )}
        </>
      )}
    </FormDrawer>
  );
}

export default RegisterImportDrawer;
