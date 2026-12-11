import { isProgramRecordId } from "../program-scope/transport";
import { hrefForViewSearch } from "../routes/paths";
import { TITLE_MAX } from "../shared/limits";
import { isPolicyRecipientState, type PolicyRecipientState } from "./transport";

export const POLICY_RECORD_TABS = ["revision", "acknowledgements", "timeline", "controls", "history"] as const;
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
};

export type PoliciesRoute =
  | { kind: "list"; q: string }
  | { kind: "record"; target: PolicyRecordTarget };

/** Parses canonical `/policies/$policyId` and legacy `/policies?policy=<id>` view searches. */
export function parsePoliciesRoute(search: string): PoliciesRoute {
  const params = new URLSearchParams(search);
  const policyIds = params.getAll("policyId");
  const legacyPolicies = params.getAll("policy");
  if (policyIds.length === 0 && legacyPolicies.length === 0) {
    return { kind: "list", q: params.get("q") ?? "" };
  }
  const canonicalPath = policyIds.length === 1 && legacyPolicies.length === 0;
  const rawId = canonicalPath
    ? policyIds[0]
    : policyIds.length === 0 && legacyPolicies.length === 1
      ? legacyPolicies[0]
      : undefined;
  const policyId = rawId !== undefined && isProgramRecordId(rawId) ? rawId : null;
  const rawTab = params.get("tab");
  const tab: PolicyRecordTab = isPolicyRecordTab(rawTab) ? rawTab : "revision";
  const hasExplicitTab = params.has("tab");
  const rawStatus = params.get("status");
  const status = tab === "acknowledgements" && isPolicyRecipientState(rawStatus) ? rawStatus : undefined;
  return {
    kind: "record",
    target: { policyId, tab, hasExplicitTab, status, canonicalPath },
  };
}

/** Caps search text at the API's `TITLE_MAX` character bound so pastes cannot trigger a 400 error. */
export function capPolicySearchQuery(value: string): string {
  const chars = [...value];
  return chars.length <= TITLE_MAX ? value : chars.slice(0, TITLE_MAX).join("");
}

/** View search string for the Policies register (`/policies`), preserving an active search query. */
export function policyListSearch(q?: string): string {
  const params = new URLSearchParams({ view: "policies" });
  const trimmed = q?.trim() ?? "";
  if (trimmed) params.set("q", trimmed);
  return `?${params}`;
}

export type PolicyRecordRouteOptions = {
  tab?: PolicyRecordTab;
  status?: PolicyRecipientState;
  /** Defaults to `true` (`/policies/$policyId`); pass `false` to stay on legacy `/policies?policy=<id>`. */
  canonicalPath?: boolean;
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
  return `?${params}`;
}

/** Canonical policy record URL (`/policies/$policyId` with optional `tab` and `status`). */
export function policyRecordHref(policyId: string, options?: Omit<PolicyRecordRouteOptions, "canonicalPath">): string {
  return hrefForViewSearch(policyRecordSearch(policyId, { ...options, canonicalPath: true }));
}
