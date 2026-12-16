import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { isProgramRecordId } from "../program-scope/transport";
import { sameAccess, sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonBlankString, isRecord } from "../shared/decoders";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { RetentionScopeError } from "../evidence-retention/transport";

export type LinkedControlRevision = components["schemas"]["LinkedControlRevision"];
export type LinkedControlPage = { links: LinkedControlRevision[]; nextBefore: string | null };

export const linkedControlKeys = {
  revision: (access: WorkspaceAccess, checkId: string, digest: string) =>
    ["check-linked-controls", ...sessionScopeKey(access), checkId, digest] as const,
};

function invalid(): Error {
  return new Error("Invalid linked controls response");
}

function decodeLink(raw: unknown): LinkedControlRevision {
  if (
    !isRecord(raw)
    || !isProgramRecordId(raw.id)
    || !isProgramRecordId(raw.controlId)
    || !Number.isSafeInteger(raw.controlRevision)
    || (raw.controlRevision as number) < 1
    || !isNonBlankString(raw.controlTitle)
  ) {
    throw invalid();
  }
  return {
    id: raw.id,
    controlId: raw.controlId,
    controlRevision: raw.controlRevision as number,
    controlTitle: raw.controlTitle,
  };
}

/** The control revisions explicitly linked to one evidence revision of a check, newest link first, 30 a page. */
export async function readLinkedControls(
  access: WorkspaceAccess,
  checkId: string,
  digest: string,
  signal: AbortSignal,
  before?: string | null,
): Promise<LinkedControlPage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/review/revisions/${encodeURIComponent(digest)}/control-links${query}`,
    { cache: "no-store", signal: withRequestTimeout(signal) },
  );
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json();
  if (!isRecord(payload)) throw invalid();
  let responseAccess: WorkspaceAccess;
  try {
    responseAccess = decodeWorkspaceAccess(payload.access);
  } catch {
    throw new RetentionScopeError();
  }
  if (!sameAccess(access, responseAccess)) throw new RetentionScopeError();
  const { links, nextBefore } = payload;
  if (!Array.isArray(links) || links.length > REGISTER_PAGE_SIZE) throw invalid();
  const decoded = links.map(decodeLink);
  if (nextBefore !== null && (typeof nextBefore !== "string" || nextBefore !== decoded.at(-1)?.id)) throw invalid();
  return { links: decoded, nextBefore };
}
