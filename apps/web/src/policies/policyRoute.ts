import { isValidMemberId } from "../assignment-members/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { hrefForViewSearch } from "../routes/paths";
import { POLICY_OWNER_FILTER_MAX } from "../shared/limits";
import { parsePageParam } from "../shared/pageParam";
import { isPolicyRecipientState } from "./recipientState";
import type { PolicyRecipientState, PolicyReviewFilter, PolicyState } from "./transport";

export const POLICY_RECORD_TABS = ["revision", "acknowledgements", "controls", "exceptions", "history", "comments"] as const;
export type PolicyRecordTab = (typeof POLICY_RECORD_TABS)[number];

const POLICY_RECORD_TAB_SET: ReadonlySet<string> = new Set(POLICY_RECORD_TABS);

export function isPolicyRecordTab(value: string | null | undefined): value is PolicyRecordTab {
  return value != null && POLICY_RECORD_TAB_SET.has(value);
}

export type PolicyRecordTarget = {
  /** Validated numeric policy ID, or null when the URL names a missing, malformed, or ambiguous policy ID. */
  policyId: string | null;
  tab: PolicyRecordTab;
  /** True when the URL carried an explicit `tab=` parameter. */
  hasExplicitTab: boolean;
  /** Active recipient filter on the Acknowledgements tab. */
  status: PolicyRecipientState | undefined;
  /** True when opened at canonical `/policies/$policyId`, false at legacy `/policies?policy=<id>`. */
  canonicalPath: boolean;
  /** The editor the address opens over the record: `?edit=draft` (the current draft) or `?edit=revision` (a new draft revision). */
  editor: PolicyRecordEditor | undefined;
};

/** The policy editor as the address names it. It is a page of its own: Back closes it, a reload and a link open it. */
export type PolicyRecordEditor = "draft" | "revision";
const POLICY_EDITOR_KEY = "edit";
const NEW_POLICY_KEY = "new";

/** The same address with the editor open (`editor`) or closed (`undefined`). */
export function withPolicyEditor(search: string, editor: PolicyRecordEditor | undefined): string {
  const params = new URLSearchParams(search);
  if (editor) params.set(POLICY_EDITOR_KEY, editor);
  else params.delete(POLICY_EDITOR_KEY);
  return `?${params}`;
}

/** The register's address with the new policy editor open (`/policies?new=policy`) or closed. */
export function withNewPolicyEditor(search: string, open: boolean): string {
  const params = new URLSearchParams(search);
  if (!params.has("view")) params.set("view", "policies");
  if (open) params.set(NEW_POLICY_KEY, "policy");
  else params.delete(NEW_POLICY_KEY);
  return `?${params}`;
}

/**
 * True when two view searches differ only by the policy editor being open: the same register or the same policy
 * record. Opening and closing the editor, with Back and Forward too, stays inside the verified view.
 */
export function samePolicyEditorPlace(currentSearch: string, nextSearch: string): boolean {
  const strip = (search: string) => {
    const params = new URLSearchParams(search);
    const hadEditor = params.has(POLICY_EDITOR_KEY) || params.has(NEW_POLICY_KEY);
    params.delete(POLICY_EDITOR_KEY);
    params.delete(NEW_POLICY_KEY);
    params.sort();
    return { view: params.get("view"), hadEditor, rest: params.toString() };
  };
  const current = strip(currentSearch);
  const next = strip(nextSearch);
  return current.view === "policies" && next.view === "policies" && current.rest === next.rest
    && current.hadEditor !== next.hadEditor;
}

export type PolicyListTab = "all" | "required" | "acknowledgements";

export function policyListTab(value: string | null): PolicyListTab {
  return value === "required" || value === "acknowledgements" ? value : "all";
}

/**
 * The states, owners and review dates that narrow the All policies list, kept in the URL beside its page as repeated
 * `state`, `owner` and `review` keys (DESIGN.md 1.4).
 */
export type PolicyFacets = {
  state: PolicyState[];
  owner: string[];
  review: PolicyReviewFilter[];
};

export const NO_POLICY_FACETS: PolicyFacets = { state: [], owner: [], review: [] };

const POLICY_STATES: readonly PolicyState[] = ["draft", "in_review", "changes_requested", "approved", "in_force", "superseded", "retired"];
const POLICY_REVIEWS: readonly PolicyReviewFilter[] = ["overdue", "scheduled", "none"];

function chosen<T extends string>(params: URLSearchParams, key: string, accepts: (value: string) => value is T): T[] {
  return [...new Set(params.getAll(key))].filter(accepts);
}

function parsePolicyFacets(params: URLSearchParams): PolicyFacets {
  return {
    state: chosen(params, "state", (value): value is PolicyState => (POLICY_STATES as readonly string[]).includes(value)),
    // The server refuses a list read that names more owners than it takes, so the first ones are kept.
    owner: chosen(params, "owner", (value): value is string => isValidMemberId(value)).slice(0, POLICY_OWNER_FILTER_MAX),
    review: chosen(params, "review", (value): value is PolicyReviewFilter => (POLICY_REVIEWS as readonly string[]).includes(value)),
  };
}

export type PoliciesRoute =
  | { kind: "list"; q: string; tab: PolicyListTab; page: number; facets: PolicyFacets; creating: boolean }
  | { kind: "record"; target: PolicyRecordTarget };

/** Parses canonical `/policies/$policyId` and legacy `/policies?policy=<id>` view searches. */
export function parsePoliciesRoute(search: string): PoliciesRoute {
  const params = new URLSearchParams(search);
  const policyIds = params.getAll("policyId");
  const legacyPolicies = params.getAll("policy");
  if (policyIds.length === 0 && legacyPolicies.length === 0) {
    return {
      kind: "list",
      q: params.get("q") ?? "",
      tab: policyListTab(params.get("tab")),
      page: parsePageParam(params.get("page")),
      facets: parsePolicyFacets(params),
      creating: params.get(NEW_POLICY_KEY) === "policy",
    };
  }
  const canonicalPath = policyIds.length === 1 && legacyPolicies.length === 0;
  const rawId = canonicalPath
    ? policyIds[0]
    : policyIds.length === 0 && legacyPolicies.length === 1
      ? legacyPolicies[0]
      : undefined;
  const policyId = rawId !== undefined && isProgramRecordId(rawId) ? rawId : null;
  const rawTab = params.get("tab");
  const tab: PolicyRecordTab = rawTab === "timeline"
    ? "history"
    : isPolicyRecordTab(rawTab)
      ? rawTab
      : "revision";
  const hasExplicitTab = params.has("tab");
  const rawEditor = params.get(POLICY_EDITOR_KEY);
  const rawStatus = params.get("status");
  const status = tab === "acknowledgements" && isPolicyRecipientState(rawStatus) ? rawStatus : undefined;
  return {
    kind: "record",
    target: { policyId, tab, hasExplicitTab, status, canonicalPath, editor: rawEditor === "draft" || rawEditor === "revision" ? rawEditor : undefined },
  };
}

/**
 * View search string for the Policies register (`/policies`), preserving an active search query, the view, the facets
 * and the page.
 */
export function policyListSearch(q?: string, tab: PolicyListTab = "all", page = 1, facets: PolicyFacets = NO_POLICY_FACETS): string {
  const params = new URLSearchParams({ view: "policies" });
  if (tab === "acknowledgements") {
    params.set("tab", tab);
    if (page > 1) params.set("page", String(page));
    return `?${params}`;
  }
  const trimmed = q?.trim() ?? "";
  if (trimmed) params.set("q", trimmed);
  if (tab !== "all") params.set("tab", tab);
  for (const state of facets.state) params.append("state", state);
  for (const owner of facets.owner) params.append("owner", owner);
  for (const review of facets.review) params.append("review", review);
  if (page > 1) params.set("page", String(page));
  return `?${params}`;
}

export type PolicyRecordRouteOptions = {
  tab?: PolicyRecordTab;
  status?: PolicyRecipientState;
  /** Defaults to `true` (`/policies/$policyId`); pass `false` to stay on legacy `/policies?policy=<id>`. */
  canonicalPath?: boolean;
  editor?: PolicyRecordEditor;
};

/** View search string that resolves through `hrefForViewSearch` to `/policies/$policyId` (or legacy `?policy=`). */
export function policyRecordSearch(policyId: string, options?: PolicyRecordRouteOptions): string {
  const canonicalPath = options?.canonicalPath ?? true;
  const params = new URLSearchParams({ view: "policies" });
  params.set(canonicalPath ? "policyId" : "policy", policyId);
  if (options?.tab && options.tab !== "revision") {
    params.set("tab", options.tab);
  }
  if (options?.tab === "acknowledgements" && options.status) {
    params.set("status", options.status);
  }
  if (options?.editor) params.set(POLICY_EDITOR_KEY, options.editor);
  return `?${params}`;
}

/** Canonical policy record URL (`/policies/$policyId` with optional `tab` and `status`). */
export function policyRecordHref(policyId: string, options?: Omit<PolicyRecordRouteOptions, "canonicalPath">): string {
  return hrefForViewSearch(policyRecordSearch(policyId, { ...options, canonicalPath: true }));
}
