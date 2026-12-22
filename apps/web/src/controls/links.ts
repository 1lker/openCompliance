import type { OcIconName } from "../ui/icons";
import { translate } from "../i18n/controlsFrameworks";
import { type Control } from "./transport";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";

/** Tabs on a control record page, in Pattern 1 order (DESIGN.md 1.9). */
export const CONTROL_TABS = ["evidence", "details", "mappings", "history", "activity", "comments"] as const;
export type ControlTab = (typeof CONTROL_TABS)[number];

export const CONTROL_TAB_ICONS = {
  evidence: "oc:evidence",
  details: "oc:partDetails",
  mappings: "oc:frameworks",
  history: "oc:activityLog",
  activity: "oc:partActivity",
  comments: "oc:markChat",
} as const satisfies Record<ControlTab, OcIconName>;

export const CONTROL_TAB_LABELS: Record<ControlTab, string> = {
  get evidence() { return translate("evidence"); },
  get details() { return translate("details"); },
  get mappings() { return translate("mappings"); },
  get history() { return translate("history"); },
  get activity() { return translate("activity"); },
  get comments() { return translate("comments"); },
};

/** What a record tab holds, from the control's live section counts; tabs without a count show none. */
export function sectionCount(control: Control, tab: ControlTab): number | undefined {
  const counts = control.sectionCounts;
  if (!counts) return undefined;
  if (tab === "evidence") return counts.evidenceItems;
  if (tab === "mappings") return counts.frameworkRequirements + counts.policies + counts.scopeEntries;
  if (tab === "activity") return counts.activityEvents;
  return undefined;
}

export function isControlTab(value: string | null | undefined): value is ControlTab {
  return value != null && (CONTROL_TABS as readonly string[]).includes(value);
}

/** Query parameters belonging to the controls register, preserved by the record page's Controls breadcrumb. */
const REGISTER_BACK_PARAMS = ["q", "owner", "review", "applicability", "evidence", "freshness", "framework", "sort", "page"] as const;

/** Extracts only valid controls-register query params from a raw search string for the `from` breadcrumb param. */
export function sanitizeControlsFrom(raw: string | null | undefined): string | undefined {
  if (!raw) return undefined;
  const source = new URLSearchParams(raw.startsWith("?") ? raw.slice(1) : raw);
  const kept = new URLSearchParams();
  for (const key of REGISTER_BACK_PARAMS) {
    const value = source.get(key);
    if (value) kept.set(key, value);
  }
  const encoded = kept.toString();
  return encoded || undefined;
}

/** Breadcrumb link back to the controls register, keeping the filters/page/peek the member came from. */
export function controlsBackHref(from?: string): string {
  const safe = sanitizeControlsFrom(from);
  return safe ? workspaceHref("controls", new URLSearchParams(safe)) : workspaceHref("controls");
}

/** The control's legacy query link as a view search, kept for links that use `?control=<id>`. */
export function controlSearch(controlId: string, revision?: number): string {
  const params = new URLSearchParams({ view: "controls", control: controlId });
  if (revision !== undefined) params.set("revision", String(revision));
  return `?${params}`;
}

/**
 * The one link to a control from another record. Without a revision it opens the control's current revision; with
 * one, it opens the current revision and says when it is newer than the revision the link was made from.
 */
export function controlHref(controlId: string, revision?: number): string {
  return controlRecordHref(controlId, revision !== undefined ? { revision } : undefined);
}

export type ControlRecordLinkOptions = {
  tab?: ControlTab;
  revision?: number;
  from?: string;
};

/** View search that resolves through `hrefForViewSearch` to `/controls/$controlId?...`. */
export function controlRecordSearch(controlId: string, options?: ControlRecordLinkOptions): string {
  const params = new URLSearchParams({ view: "controls", controlId });
  if (options?.tab) params.set("tab", options.tab);
  if (options?.revision !== undefined) params.set("revision", String(options.revision));
  const safeFrom = sanitizeControlsFrom(options?.from);
  if (safeFrom) params.set("from", safeFrom);
  return `?${params}`;
}

/** Canonical control record page URL: `/controls/$controlId` with optional `tab`, `revision`, and `from`. */
export function controlRecordHref(controlId: string, options?: ControlRecordLinkOptions): string {
  return hrefForViewSearch(controlRecordSearch(controlId, options));
}

/** Legacy query-form control record search (`/controls?control=$id&...`) for staying in query form on tab switches. */
export function controlLegacyRecordSearch(controlId: string, options?: ControlRecordLinkOptions): string {
  const params = new URLSearchParams({ view: "controls", control: controlId });
  if (options?.tab) params.set("tab", options.tab);
  if (options?.revision !== undefined) params.set("revision", String(options.revision));
  const safeFrom = sanitizeControlsFrom(options?.from);
  if (safeFrom) params.set("from", safeFrom);
  return `?${params}`;
}
