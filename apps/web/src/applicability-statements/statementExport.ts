import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { ApiError } from "../shared/apiError";
import { EVIDENCE_OBJECT_MAX_BYTES } from "../shared/limits";
import { verifyStatementExport, type Statement, type StatementEntry } from "./transport";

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
      if (total > EVIDENCE_OBJECT_MAX_BYTES) {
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

async function sha256Digest(bytes: ArrayBuffer): Promise<string | null> {
  if (typeof crypto === "undefined" || !crypto.subtle) return null;
  try {
    const hash = await crypto.subtle.digest("SHA-256", bytes);
    return `sha256:${Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
  } catch {
    return null;
  }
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
    disposition !== `attachment; filename=${filename}`
    && disposition !== `attachment; filename="${filename}"`
    && disposition !== `attachment; filename="${filename}"; filename*=UTF-8''${encodeURIComponent(filename)}`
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
  const digest = await sha256Digest(bytes);
  return { blob, filename, size: blob.size, digest };
}
