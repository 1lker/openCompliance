import { ListItem } from "@astryxdesign/core/List";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { BODY_LIMIT_2M } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { FilesField } from "../ui/forms/FilesField";
import { Rows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { policyCount, skippedNotice, type BatchNotice } from "./batchNotice";
import { importPolicyFile, type PolicyRevision } from "./transport";

/** The extensions the server reads: `.md` and `.markdown` as Markdown, `.docx` as Word. */
const EXTENSIONS = [".md", ".markdown", ".docx"];

/** Why a file did not become a draft. */
export type ImportFailure = "type" | "unreadable" | "too_large" | "empty" | "failed";
export type PolicyImportOutcome = {
  drafts: PolicyRevision[];
  failed: { name: string; reason: ImportFailure }[];
};

const FAILURE_LABELS: Record<ImportFailure, string> = {
  type: "Not a Markdown or Word file",
  unreadable: "Could not be read",
  too_large: "Too large to import",
  empty: "No text to import",
  failed: "Could not be saved",
};

/** The import's toast, when it made any draft, and its notice of the files it skipped with why, when it skipped any. */
export function importSummary({ drafts, failed }: PolicyImportOutcome): { message: string | null; notice: BatchNotice | null } {
  const count = failed.length;
  return {
    message: drafts.length > 0 ? `Imported ${policyCount(drafts.length)}` : null,
    notice: skippedNotice(
      `${count} ${count === 1 ? "file was" : "files were"} not imported`,
      failed.map(({ name, reason }) => ({ title: name, reason: FAILURE_LABELS[reason] })),
    ),
  };
}

/** The server refuses a file it cannot read as its extension says with the same status as a wrong extension. */
function failureOf(file: File, failure: unknown): ImportFailure {
  if (!(failure instanceof ApiError)) return "failed";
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
  const [files, setFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const inflight = useRef<AbortController | null>(null);
  /** One request ID for each chosen file while the dialog is open, so importing it again never makes a second draft. */
  const requestIds = useRef(new WeakMap<File, string>());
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
      let requestId = requestIds.current.get(file);
      if (requestId === undefined) {
        requestId = createRequestId("policy-import");
        requestIds.current.set(file, requestId);
      }
      try {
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
  return (
    <FormDialog
      title="Import policies"
      onClose={onClose}
      onSubmit={() => void run()}
      submitLabel={count === 0 ? "Import" : count === 1 ? "Import 1 file" : `Import ${count} files`}
      isSubmitting={busy}
      isSubmitDisabled={count === 0}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <FilesField
        label="Markdown or Word files"
        description="Each becomes a draft."
        accept={EXTENSIONS.join(",")}
        files={files}
        isDisabled={busy}
        onChange={setFiles}
      />
      {count > 0 && (
        <Rows kind="log" aria-label="Chosen files">
          {files.map((file, index) => <ListItem key={`${index}:${file.name}`} label={<bdi>{file.name}</bdi>} />)}
        </Rows>
      )}
    </FormDialog>
  );
}
