import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { ListItem } from "@astryxdesign/core/List";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isOutcomeUnknown } from "../data/queryClient";
import { apiErrorCode } from "../shared/apiError";
import { POLICY_IMPORT_BODY_BYTES } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { FilesField } from "../ui/forms/FilesField";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { Rows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { batchTitle, type BatchNotice } from "./batchNotice";
import type { PdfDoubt } from "./pdfPolicy";
import { importPolicyFile, type PolicyRevision } from "./transport";
import type { WordLoss } from "./wordLosses";

/** The server reads `.md` and `.markdown` as Markdown and `.docx` as Word; the text of a `.pdf` is read here first. */
const PDF = ".pdf";
const WORD = ".docx";
const EXTENSIONS = [".md", ".markdown", WORD, PDF];

/** Why a file did not become a draft. */
export type ImportFailure = "type" | "unreadable" | "too_large" | "empty" | "page" | "locked" | "malware" | "not_scannable" | "scanner"
  | "failed" | "unconfirmed";
export type PolicyImportOutcome = {
  drafts: PolicyRevision[];
  failed: { name: string; reason: ImportFailure; /** The page the reason `page` is about. */ page?: number }[];
  /** The files whose draft does not hold, or may not hold, what the file shows. */
  toCheck: { name: string; doubts: ImportDoubt[] }[];
};
/** What to compare in a draft. A Word file has no fixed pages to name. */
type ImportDoubt = PdfDoubt | { kind: WordLoss; pages?: undefined };

const FAILURE_LABELS: Record<Exclude<ImportFailure, "page">, string> = {
  get type() { return translate("policies.notAPolicyFile"); },
  get unreadable() { return translate("policies.couldNotBeRead"); },
  get too_large() { return translate("policies.tooLargeToImport"); },
  get empty() { return translate("policies.noTextToImport"); },
  get locked() { return translate("policies.passwordProtected"); },
  get malware() { return translate("policies.malwareFound"); },
  get not_scannable() { return translate("policies.scanCannotRead"); },
  get scanner() { return translate("policies.scanNotAnswering"); },
  get failed() { return translate("policies.couldNotBeSaved"); },
  get unconfirmed() { return translate("policies.importNotConfirmed"); },
};

const DOUBT_LABELS: Record<ImportDoubt["kind"], string> = {
  get letters() { return translate("policies.lettersMayBeWrong"); },
  get struck() { return translate("policies.textMayBeStruck"); },
  get order() { return translate("policies.orderMayBeWrong"); },
  get hidden() { return translate("policies.holdsHiddenText"); },
  get pictures() { return translate("policies.picturesLeftOut"); },
  get text_boxes() { return translate("policies.textBoxesLeftOut"); },
  get footnotes() { return translate("policies.footnotesLeftOut"); },
  get headers() { return translate("policies.headersLeftOut"); },
  get comments() { return translate("policies.commentsLeftOut"); },
  get symbols() { return translate("policies.symbolsLeftOut"); },
  get numbers() { return translate("policies.listNumbersLeftOut"); },
  get tracked() { return translate("policies.trackedChangesAccepted"); },
  get tables() { return translate("policies.mergedCellsSplit"); },
  get raised() { return translate("policies.raisedTextLevel"); },
  get equations() { return translate("policies.equationsFlattened"); },
  get struck_word() { return translate("policies.struckTextKept"); },
  get hidden_word() { return translate("policies.holdsHiddenText"); },
  get unchecked() { return translate("policies.leftOutUnknown"); },
};

/** `2, 4–6` for the pages 2, 4, 5 and 6. */
function pageRanges(pages: number[]): string {
  const ranges: [number, number][] = [];
  for (const page of pages) {
    const last = ranges.at(-1);
    if (last?.[1] === page - 1) last[1] = page;
    else ranges.push([page, page]);
  }
  return ranges.map(([from, to]) => (from === to ? formatInlineCount(from) : `${formatInlineCount(from)}–${formatInlineCount(to)}`)).join(", ");
}

/** A sentence for each reason that names every file it applies to: a doubt left out would pass for certain. */
function namedByReason(files: { name: string; reason: string }[]): string {
  const names = new Map<string, string[]>();
  for (const { name, reason } of files) names.set(reason, [...(names.get(reason) ?? []), name]);
  // A file's pages are joined with commas, so the files are not.
  return [...names].map(([reason, items]) => translate("policies.skippedItems", { reason, items: items.join("; ") })).join(" ");
}

function doubtsOf({ name, doubts }: PolicyImportOutcome["toCheck"][number]): { name: string; reason: string }[] {
  return doubts.map(({ kind, pages }) => ({
    name: pages ? translate("policies.fileOnPages", { count: pages.length, file: name, pages: pageRanges(pages) }) : name,
    reason: DOUBT_LABELS[kind],
  }));
}

function failureLabel({ reason, page }: PolicyImportOutcome["failed"][number]): string {
  return reason === "page" ? translate("policies.pageNotReadable", { page: formatInlineCount(page ?? 1) }) : FAILURE_LABELS[reason];
}

/** The import's toast, when it made any draft, and its notice of the files it skipped and the drafts to check, with why. */
export function importSummary({ drafts, failed, toCheck }: PolicyImportOutcome): { message: string | null; notice: BatchNotice | null } {
  const unconfirmed = failed.filter(({ reason }) => reason === "unconfirmed").length;
  const refused = failed.length - unconfirmed;
  const skipped = batchTitle(
    refused ? translate("policies.notImported", { count: refused, value: formatInlineCount(refused) }) : "",
    unconfirmed ? translate("policies.importUnconfirmed", { count: unconfirmed, value: formatInlineCount(unconfirmed) }) : "",
  );
  const title = batchTitle(
    skipped,
    toCheck.length ? translate("policies.draftsToCheck", { count: toCheck.length, value: formatInlineCount(toCheck.length) }) : "",
  );
  const named = [...failed.map((file) => ({ name: file.name, reason: failureLabel(file) })), ...toCheck.flatMap(doubtsOf)];
  return {
    message: drafts.length > 0 ? translate("policies.imported", { count: drafts.length, value: formatInlineCount(drafts.length) }) : null,
    notice: named.length > 0 ? { title, description: namedByReason(named) } : null,
  };
}

/** The server refuses a file it cannot read as its extension says with the same status as a wrong extension. */
function failureOf(file: File, failure: unknown): ImportFailure {
  switch (apiErrorCode(failure)) {
    case "file_malware_found": return "malware";
    case "file_not_scannable": return "not_scannable";
    case "malware_scanner_unavailable": return "scanner";
  }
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
  return 4 * Math.ceil(file.size / 3) > POLICY_IMPORT_BODY_BYTES;
}

const isPdf = (file: File) => file.name.toLowerCase().endsWith(PDF);

const isWord = (file: File) => file.name.toLowerCase().endsWith(WORD);

/** What the draft of a Word file does not hold. A file that cannot be looked through is named too, never passed as whole. */
async function lostFrom(word: File, picturesLeftOut: number): Promise<ImportDoubt[]> {
  try {
    const { wordLosses } = await import("./wordLosses");
    const lost = new Set(wordLosses(await word.arrayBuffer()));
    if (picturesLeftOut > 0) lost.add("pictures");
    return [...lost].map((kind) => ({ kind }));
  } catch {
    return [{ kind: "unchecked" }];
  }
}

/** A PDF's text as a Markdown file of the same name, which the server reads. */
async function textOf(pdf: File, signal: AbortSignal): Promise<{ file: File; doubts: PdfDoubt[] }> {
  const { pdfPolicyMarkdown } = await import("./pdfPolicy");
  const { markdown, doubts } = await pdfPolicyMarkdown(pdf, signal);
  return { file: new File([markdown], `${pdf.name.slice(0, -PDF.length)}.md`, { type: "text/markdown" }), doubts };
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
  const reached = useRef<PolicyImportOutcome>({ drafts: [], failed: [], toCheck: [] });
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
    const outcome: PolicyImportOutcome = { drafts: [], failed: [], toCheck: [] };
    reached.current = outcome;
    for (const chosen of files) {
      let file = chosen;
      let doubts: ImportDoubt[] = [];
      setIsReading(isPdf(chosen));
      if (isPdf(chosen)) {
        try {
          ({ file, doubts } = await textOf(chosen, controller.signal));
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
        // No time limit, as for an evidence upload: a file with pictures can take minutes on a slow line, and Stop ends it.
        const { draft, picturesLeftOut } = await importPolicyFile(access, file, requestId, controller.signal);
        outcome.drafts.push(draft);
        if (isWord(chosen)) doubts = await lostFrom(chosen, picturesLeftOut);
        if (controller.signal.aborted) return;
        if (doubts.length > 0) outcome.toCheck.push({ name: chosen.name, doubts });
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
