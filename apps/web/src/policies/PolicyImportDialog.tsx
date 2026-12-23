import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { ListItem } from "@astryxdesign/core/List";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isOutcomeUnknown } from "../data/queryClient";
import { BODY_LIMIT_2M } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { FilesField } from "../ui/forms/FilesField";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { Rows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { batchTitle, skippedNotice, type BatchNotice } from "./batchNotice";
import { importPolicyFile, type PolicyRevision } from "./transport";

/** The extensions the server reads: `.md` and `.markdown` as Markdown, `.docx` as Word. */
const EXTENSIONS = [".md", ".markdown", ".docx"];

/** Why a file did not become a draft. */
export type ImportFailure = "type" | "unreadable" | "too_large" | "empty" | "failed" | "unconfirmed";
export type PolicyImportOutcome = {
  drafts: PolicyRevision[];
  failed: { name: string; reason: ImportFailure }[];
};

const FAILURE_LABELS: Record<ImportFailure, string> = {
  get type() { return translate("policies.notAMarkdownOrWordFile"); },
  get unreadable() { return translate("policies.couldNotBeRead"); },
  get too_large() { return translate("policies.tooLargeToImport"); },
  get empty() { return translate("policies.noTextToImport"); },
  get failed() { return translate("policies.couldNotBeSaved"); },
  get unconfirmed() { return translate("policies.importNotConfirmed"); },
};

/** The import's toast, when it made any draft, and its notice of the files it skipped with why, when it skipped any. */
export function importSummary({ drafts, failed }: PolicyImportOutcome): { message: string | null; notice: BatchNotice | null } {
  const unconfirmed = failed.filter(({ reason }) => reason === "unconfirmed").length;
  const refused = failed.length - unconfirmed;
  const title = batchTitle(
    refused ? translate("policies.notImported", { count: refused, value: formatInlineCount(refused) }) : "",
    unconfirmed ? translate("policies.importUnconfirmed", { count: unconfirmed, value: formatInlineCount(unconfirmed) }) : "",
  );
  return {
    message: drafts.length > 0 ? translate("policies.imported", { count: drafts.length, value: formatInlineCount(drafts.length) }) : null,
    notice: skippedNotice(
      title,
      failed.map(({ name, reason }) => ({ title: name, reason: FAILURE_LABELS[reason] })),
    ),
  };
}

/** The server refuses a file it cannot read as its extension says with the same status as a wrong extension. */
function failureOf(file: File, failure: unknown): ImportFailure {
  // Without the server's own answer the draft may have been saved.
  if (!(failure instanceof ApiError) || isOutcomeUnknown(failure)) return "unconfirmed";
  if (failure.status === 415) {
    const name = file.name.toLowerCase();
    return EXTENSIONS.some((extension) => name.endsWith(extension)) ? "unreadable" : "type";
  }
  if (failure.status === 413) return "too_large";
  if (failure.code === "document_empty") return "empty";
  if (failure.status === 422 || failure.status === 400) return "unreadable";
  return "failed";
}

/** A file whose base64 text alone would pass the request limit never reaches the server. */
function tooLarge(file: File): boolean {
  return 4 * Math.ceil(file.size / 3) > BODY_LIMIT_2M;
}

/**
 * Imports existing policies: each chosen Markdown or Word file becomes a new draft, titled by its first heading or
 * else by its file name. Files go one at a time, and a file that cannot be read is reported, never dropped.
 */
export default function PolicyImportDialog({
  access,
  onClose,
  onDone,
  onAccessChange,
  returnFocusFallbackRef,
}: {
  access: WorkspaceAccess;
  onClose: () => void;
  onDone: (outcome: PolicyImportOutcome) => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
}) {
  const { t } = useTranslation(["policies-risks-checks", "controls-frameworks"]);
  const [files, setFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const inflight = useRef<AbortController | null>(null);
  useEffect(() => () => inflight.current?.abort(), []);

  async function run() {
    if (inflight.current || files.length === 0) return;
    const controller = new AbortController();
    inflight.current = controller;
    setBusy(true);
    const outcome: PolicyImportOutcome = { drafts: [], failed: [] };
    for (const file of files) {
      if (tooLarge(file)) {
        outcome.failed.push({ name: file.name, reason: "too_large" });
        continue;
      }
      try {
        const requestId = createRequestId("policy-import");
        outcome.drafts.push(await importPolicyFile(access, file, requestId, withRequestTimeout(controller.signal)));
      } catch (failure: unknown) {
        if (controller.signal.aborted) return;
        const refused = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
        if (refused || failure instanceof ControlScopeError) {
          inflight.current = null;
          setBusy(false);
          onAccessChange(refused ? failure : undefined);
          return;
        }
        outcome.failed.push({ name: file.name, reason: failureOf(file, failure) });
      }
    }
    inflight.current = null;
    setBusy(false);
    onDone(outcome);
  }

  const count = files.length;
  const { showMissing, missingStatus } = useMissingInput(count === 0 ? ["files", t("controls-frameworks:chooseAFileToImport")] : null);
  return (
    <FormDialog
      title={t("policies.importPolicies")}
      onClose={onClose}
      onSubmit={() => void run()}
      submitLabel={count === 0 ? t("policies.import") : t("policies.importFiles", { count, value: formatInlineCount(count) })}
      isSubmitting={busy}
      onMissing={showMissing}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <FilesField
        label={t("policies.markdownOrWordFiles")}
        labelTooltip={t("policies.eachBecomesADraft")}
        accept={EXTENSIONS.join(",")}
        files={files}
        status={missingStatus("files")}
        isDisabled={busy}
        onChange={setFiles}
      />
      {count > 0 && (
        <Rows kind="log" aria-label={t("policies.chosenFiles")}>
          {files.map((file, index) => <ListItem key={`${index}:${file.name}`} label={<bdi>{file.name}</bdi>} />)}
        </Rows>
      )}
    </FormDialog>
  );
}
