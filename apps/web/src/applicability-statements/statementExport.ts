import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { verifyStatementExport, type Statement, type StatementEntry } from "./transport";

const maxBytes = 8 * 1024 * 1024;

async function readArtifact(response: Response) {
  const reader = response.body?.getReader();
  if (!reader) throw new ControlScopeError();
  const chunks: BlobPart[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => undefined);
        throw new ControlScopeError();
      }
      chunks.push(new Uint8Array(value));
    }
  } finally {
    reader.releaseLock();
  }
  return new Blob(chunks, { type: "application/json" });
}

export async function exportStatement(access: WorkspaceAccess, statement: Statement, known: readonly StatementEntry[], signal: AbortSignal) {
  if (!isProgramRecordId(statement.id) || access.role !== "operator" || access.workspaceId === "demo") throw new ControlScopeError();
  const filename = `applicability-statement-${statement.id}.json`;
  const response = await fetch(`/api/program/applicability-statements/${encodeURIComponent(statement.id)}/export`, {
    method: "POST",
    mode: "same-origin",
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
    signal,
  });
  if (!response.ok) throw new ApiError(response.status);
  const mime = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  const disposition = response.headers.get("content-disposition");
  if (response.status !== 200 || mime !== "application/json" || (
    disposition !== `attachment; filename=${filename}` && disposition !== `attachment; filename="${filename}"`
  )) throw new ControlScopeError();
  const blob = await readArtifact(response);
  const bytes = await blob.arrayBuffer();
  signal.throwIfAborted();
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new ControlScopeError();
  }
  verifyStatementExport(text, statement, known);
  return { blob, filename };
}
