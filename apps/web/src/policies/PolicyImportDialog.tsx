import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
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

/** The server reads `.md` and `.markdown` as Markdown and `.docx` as Word; the text of a `.pdf` is read here first. */
const PDF = ".pdf";
const EXTENSIONS = [".md", ".markdown", ".docx", PDF];

/** Why a file did not become a draft. */
export type ImportFailure = "type" | "unreadable" | "too_large" | "empty" | "page" | "locked" | "failed" | "unconfirmed";
export type PolicyImportOutcome = {
  drafts: PolicyRevision[];
  failed: { name: string; reason: ImportFailure; /** The page the reason `page` is about. */ page?: number }[];
  /** The files whose draft holds text that cannot be seen in the PDF. */
  hidden: { name: string }[];
};

const FAILURE_LABELS: Record<Exclude<ImportFailure, "page">, string> = {
  get type() { return translate("policies.notAPolicyFile"); },
  get unreadable() { return translate("policies.couldNotBeRead"); },
  get too_large() { return translate("policies.tooLargeToImport"); },
  get empty() { return translate("policies.noTextToImport"); },
  get locked() { return translate("policies.passwordProtected"); },
  get failed() { return translate("policies.couldNotBeSaved"); },
  get unconfirmed() { return translate("policies.importNotConfirmed"); },
};

function failureLabel({ reason, page }: PolicyImportOutcome["failed"][number]): string {
  return reason === "page" ? translate("policies.pageNotReadable", { page: formatInlineCount(page ?? 1) }) : FAILURE_LABELS[reason];
}

/** The import's toast, when it made any draft, and its notice of the files it skipped and the drafts to check, with why. */
export function importSummary({ drafts, failed, hidden }: PolicyImportOutcome): { message: string | null; notice: BatchNotice | null } {
  const unconfirmed = failed.filter(({ reason }) => reason === "unconfirmed").length;
  const refused = failed.length - unconfirmed;
  const skipped = batchTitle(
    refused ? translate("policies.notImported", { count: refused, value: formatInlineCount(refused) }) : "",
    unconfirmed ? translate("policies.importUnconfirmed", { count: unconfirmed, value: formatInlineCount(unconfirmed) }) : "",
  );
  const title = batchTitle(
    skipped,
    hidden.length ? translate("policies.draftsToCheck", { count: hidden.length, value: formatInlineCount(hidden.length) }) : "",
  );
  return {
    message: drafts.length > 0 ? translate("policies.imported", { count: drafts.length, value: formatInlineCount(drafts.length) }) : null,
    notice: skippedNotice(
      title,
      [
        ...failed.map((file) => ({ title: file.name, reason: failureLabel(file) })),
        ...hidden.map(({ name }) => ({ title: name, reason: translate("policies.holdsHiddenText") })),
      ],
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

const isPdf = (file: File) => file.name.toLowerCase().endsWith(PDF);

/** A PDF's text as a Markdown file of the same name, which the server reads. */
async function textOf(pdf: File, signal: AbortSignal): Promise<{ file: File; hasHiddenText: boolean }> {
  const { pdfPolicyMarkdown } = await import("./pdfPolicy");
  const { markdown, hasHiddenText } = await pdfPolicyMarkdown(pdf, signal);
  return { file: new File([markdown], `${pdf.name.slice(0, -PDF.length)}.md`, { type: "text/markdown" }), hasHiddenText };
}

/** Why a PDF's text was not read. The reader's own code may also fail to load, which says nothing about the file. */
function pdfFailure(failure: unknown): { reason: ImportFailure; page?: number } {
  const { reason, page } = failure instanceof Error ? failure as Error & { reason?: unknown; page?: number } : {};
  if (reason === "page") return { reason, page };
  return { reason: reason === "locked" || reason === "empty" || reason === "too_large" || reason === "unreadable" ? reason : "failed" };
}

/**
 * Imports existing policies: each chosen Markdown, Word or PDF file becomes a new draft, titled by its first heading or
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
  const [isReading, setIsReading] = useState(false);
  const reached = useRef<PolicyImportOutcome>({ drafts: [], failed: [], hidden: [] });
  const inflight = useRef<AbortController | null>(null);
  useEffect(() => () => inflight.current?.abort(), []);

  /** Stops before the PDF being read is saved. What was saved before it stays, and is reported. */
  function stop() {
    inflight.current?.abort();
    inflight.current = null;
    const { drafts, failed } = reached.current;
    if (drafts.length + failed.length > 0) onDone(reached.current);
    else onClose();
  }

  async function run() {
    if (inflight.current || files.length === 0) return;
    const controller = new AbortController();
    inflight.current = controller;
    setBusy(true);
    const outcome: PolicyImportOutcome = { drafts: [], failed: [], hidden: [] };
    reached.current = outcome;
    for (const chosen of files) {
      let file = chosen;
      let hasHiddenText = false;
      setIsReading(isPdf(chosen));
      if (isPdf(chosen)) {
        try {
          ({ file, hasHiddenText } = await textOf(chosen, controller.signal));
        } catch (failure: unknown) {
          if (controller.signal.aborted) return;
          outcome.failed.push({ name: chosen.name, ...pdfFailure(failure) });
          continue;
        }
        if (controller.signal.aborted) return;
        setIsReading(false);
      }
      if (tooLarge(file)) {
        outcome.failed.push({ name: chosen.name, reason: "too_large" });
        continue;
      }
      try {
        const requestId = createRequestId("policy-import");
        outcome.drafts.push(await importPolicyFile(access, file, requestId, withRequestTimeout(controller.signal)));
        if (hasHiddenText) outcome.hidden.push({ name: chosen.name });
      } catch (failure: unknown) {
        if (controller.signal.aborted) return;
        const refused = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
        if (refused || failure instanceof ControlScopeError) {
          inflight.current = null;
          setBusy(false);
          onAccessChange(refused ? failure : undefined);
          return;
        }
        outcome.failed.push({ name: chosen.name, reason: failureOf(file, failure) });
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
      onStop={isReading ? stop : undefined}
      onMissing={showMissing}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      {files.some(isPdf) && <Banner status="info" title={t("policies.comparePdfDraft")} description={t("policies.leftOutOfPdf")} />}
      <FilesField
        label={t("policies.policyFiles")}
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
