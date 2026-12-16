import { FileInput } from "@astryxdesign/core/FileInput";
import { ListItem } from "@astryxdesign/core/List";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { BODY_LIMIT_2M } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { Rows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { batchMessage, policyCount, type SkippedItems } from "./SkippedItemsDialog";
import { importPolicyFile, type PolicyRevision } from "./transport";

const ACCEPTED = ".md,.markdown,.docx";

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
  failed: "Could not be saved; try again",
};

/** The import's toast message, and the files it skipped with why, for its "Show skipped". */
export function importSummary({ drafts, failed }: PolicyImportOutcome): { message: string; skipped: SkippedItems } {
  return {
    message: batchMessage(`Imported ${policyCount(drafts.length)}`, failed.length),
    skipped: {
      title: "Skipped files",
      items: failed.map(({ name, reason }, index) => ({ key: `${index}:${name}`, name, reason: FAILURE_LABELS[reason] })),
    },
  };
}

function failureOf(failure: unknown): ImportFailure {
  if (!(failure instanceof ApiError)) return "failed";
  if (failure.status === 415) return "type";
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
        outcome.drafts.push(await importPolicyFile(
          access,
          file,
          createRequestId("policy-import"),
          withRequestTimeout(controller.signal),
        ));
      } catch (failure: unknown) {
        if (controller.signal.aborted) return;
        const refused = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
        if (refused || failure instanceof ControlScopeError) {
          inflight.current = null;
          setBusy(false);
          onAccessChange(refused ? failure : undefined);
          return;
        }
        outcome.failed.push({ name: file.name, reason: failureOf(failure) });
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
      <FileInput
        label="Policy files"
        description="Markdown or Word files. Each becomes a draft."
        accept={ACCEPTED}
        isMultiple
        value={files}
        isDisabled={busy}
        onChange={(chosen) => setFiles(chosen === null ? [] : Array.isArray(chosen) ? chosen : [chosen])}
      />
      {count > 0 && (
        <Rows kind="log" aria-label="Chosen files">
          {files.map((file, index) => <ListItem key={`${index}:${file.name}`} label={<bdi>{file.name}</bdi>} />)}
        </Rows>
      )}
    </FormDialog>
  );
}
