import { formatCount } from "../ui/format";
import { translate } from "../i18n/controlsFrameworks";
import type { components } from "../generated/schema";
import type { WorkspaceAccess } from "../api";
import { listControls, requestControlResponse } from "../controls/transport";
import { isRecord, isStringArray } from "../shared/decoders";
import { ID_MAX, TITLE_MAX, TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { packKeys } from "./queries";

type Schema = components["schemas"];
export type Item = Schema["EditorItem"] & { parent: string | null; description: string | null };
export type Document = Omit<Schema["EditorDocument"], "items"> & { items: Item[] };
export type Version = { document: Document; revision: number; baseEdition: string | null };
type Choice = Schema["EditorChoice"];
const path = "/api/framework-packs/editor";

export const editorKey = (access: WorkspaceAccess, framework?: string) =>
  [...packKeys.all(access), "editor", framework ?? null] as const;

export async function choices(access: WorkspaceAccess, signal: AbortSignal) {
  const { payload } = await requestControlResponse(path, access, { signal: withRequestTimeout(signal) });
  if (!Array.isArray(payload.choices) || !payload.choices.every((c): c is Choice =>
    isRecord(c) && typeof c.framework === "string" && typeof c.name === "string" && typeof c.draft === "boolean")) {
    throw new Error("Invalid custom frameworks");
  }
  return payload.choices;
}

const nullableText = (value: unknown) => value === null || typeof value === "string";

export async function loadVersion(access: WorkspaceAccess, framework: string, signal: AbortSignal): Promise<Version> {
  const { payload } = await requestControlResponse(path + "?" + new URLSearchParams({ framework }), access,
    { signal: withRequestTimeout(signal) });
  const doc = payload.document;
  if (!Number.isInteger(payload.revision) || !nullableText(payload.baseEdition) || !isRecord(doc)
    || doc.framework !== framework || typeof doc.name !== "string" || typeof doc.edition !== "string"
    || typeof doc.sourceNote !== "string" || typeof doc.licenceNote !== "string"
    || !Array.isArray(doc.items) || !doc.items.every((item) => isRecord(item)
      && typeof item.identifier === "string" && typeof item.title === "string" && nullableText(item.description)
      && nullableText(item.parent) && typeof item.section === "boolean" && isStringArray(item.controlIds))) {
    throw new Error("Invalid custom framework");
  }
  return payload as unknown as Version;
}

export async function controlOptions(access: WorkspaceAccess, signal: AbortSignal) {
  const options = new Map<string, string>();
  const seen = new Set<string>();
  let before: string | null = null;
  do {
    const page = await listControls(access, before, withRequestTimeout(signal));
    for (const control of page.controls) options.set(control.id, control.title);
    before = page.nextBefore ?? null;
    if (before && seen.has(before)) throw new Error("Repeated control page");
    if (before) seen.add(before);
  } while (before);
  return Array.from(options, ([value, label]) => ({ value, label }));
}

export async function saveVersion(access: WorkspaceAccess, version: Version, publish: boolean, discard: boolean, requestId: string): Promise<Schema["EditorSaved"]> {
  const { payload } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal: withRequestTimeout(),
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, discard,
      document: version.document, revision: version.revision, baseEdition: version.baseEdition, publish } satisfies Schema["EditorWrite"]),
  });
  if (typeof payload.revision !== "number" || !Number.isInteger(payload.revision) || payload.revision <= version.revision
    || typeof payload.levelEnded !== "boolean") throw new Error("Unexpected revision");
  return payload as unknown as Schema["EditorSaved"];
}

export function newVersion(): Version {
  return { revision: 0, baseEdition: null, document: {
    framework: "", name: "", edition: "", items: [],
    sourceNote: translate("writtenInThisWorkspace"), licenceNote: translate("forInternalUse"),
  } };
}

/** The document as it is sent: each child names its parent by the ID that the parent has now. */
export function withParentIds(document: Document, parents: readonly (number | null)[]): Document {
  return { ...document, items: document.items.map((item, i) => {
    const position = parents[i];
    return { ...item, parent: position == null ? null : document.items[position]?.identifier ?? null };
  }) };
}

export function slug(value: string, max: number) {
  return value.length <= max && /^[a-z0-9]+([._-][a-z0-9]+)*$/.test(value);
}

export function itemProblems(items: Item[]) {
  const counts = new Map<string, number>();
  for (const item of items) counts.set(item.identifier, (counts.get(item.identifier) ?? 0) + 1);
  return items.map(({ identifier, title, description }) => ({
    identifier: !identifier || identifier.length > ID_MAX || !identifier.split(/[._-]/).every((part) =>
      /^[a-zA-Z0-9()&]+( [a-zA-Z0-9()&]+)*$/.test(part))
      ? translate("useUpTo1LettersDigitsSingleSpaces", { value: ID_MAX })
      : counts.get(identifier) !== 1 ? translate("useAUniqueID") : undefined,
    title: !title.trim() || title.length > TITLE_MAX ? translate("enterATitleOfUpTo1Characters", { value: formatCount(TITLE_MAX) }) : undefined,
    description: description && description.length > TEXT_MAX ? translate("useUpTo1Characters", { value: TEXT_MAX }) : undefined,
  }));
}
