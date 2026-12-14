import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { listControlsPage } from "../controls/transport";
import { listPolicies } from "../policies/transport";
import { policyRecordHref } from "../policies/policyRoute";
import { listRisks } from "../risk-register/transport";
import { riskPeekHref } from "../risk-register/route";
import { hrefForViewSearch } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import type { RecordCommand } from "../ui/CommandMenu";
import { listVendors } from "../vendors/transport";
import { parseVendorRoute, vendorPeekHref } from "../vendors/route";
import { viewIcons } from "../workspace-nav";
import { isRoleRestricted } from "../workspace-session/selectors";

/** How many records of one kind the command menu lists; the register's own search holds the rest. */
const PER_KIND = 4;

type Kind = {
  view: "controls" | "risk-register" | "policies" | "vendors";
  group: string;
  find: (access: WorkspaceAccess, query: string, signal: AbortSignal) => Promise<RecordCommand[]>;
};

const kinds: readonly Kind[] = [
  {
    view: "controls",
    group: "Controls",
    find: async (access, query, signal) => {
      const page = await listControlsPage(access, { q: query }, signal);
      return page.controls.slice(0, PER_KIND).map((control) => ({
        id: `record:control:${control.id}`,
        label: control.title,
        group: "Controls",
        icon: viewIcons.controls,
        hint: control.requirementRefs?.slice(0, 2).join(" · ") || undefined,
        href: hrefForViewSearch(`?view=controls&peek=control:${encodeURIComponent(control.id)}`),
      }));
    },
  },
  {
    view: "risk-register",
    group: "Risks",
    find: async (access, query, signal) => {
      const page = await listRisks(access, null, signal, query);
      return page.items.slice(0, PER_KIND).map((risk) => ({
        id: `record:risk:${risk.id}`,
        label: risk.title,
        group: "Risks",
        icon: viewIcons["risk-register"],
        href: riskPeekHref(risk.id),
      }));
    },
  },
  {
    view: "policies",
    group: "Policies",
    find: async (access, query, signal) => {
      const page = await listPolicies(access, null, signal, query);
      return page.items.slice(0, PER_KIND).map((policy) => ({
        id: `record:policy:${policy.id}`,
        label: policy.title,
        group: "Policies",
        icon: viewIcons.policies,
        href: policyRecordHref(policy.id),
      }));
    },
  },
  {
    view: "vendors",
    group: "Vendors",
    find: async (_access, query, signal) => {
      const page = await listVendors({ view: "all", search: query }, null, signal);
      const route = parseVendorRoute("");
      return page.vendors.slice(0, PER_KIND).map((vendor) => ({
        id: `record:vendor:${vendor.id}`,
        label: vendor.name,
        group: "Vendors",
        icon: viewIcons.vendors,
        hint: vendor.service || undefined,
        href: vendorPeekHref(route, vendor.id),
      }));
    },
  },
];

/**
 * Record search for the command menu (preview): asks each register the member may open for records matching the
 * typed words, through the same list endpoints and `q` / `search` parameters the registers' own search boxes use, and
 * lists a few of each kind under its register's name. A kind that fails or is refused is left out; the pages and
 * commands still show. Answers are cached per session scope for half a minute, so retyping a word does not ask again.
 */
export function useRecordSearch(access: WorkspaceAccess | undefined) {
  const queryClient = useQueryClient();
  return useCallback(async (query: string, signal: AbortSignal): Promise<RecordCommand[]> => {
    if (!access) return [];
    const allowed = kinds.filter((kind) => !isRoleRestricted(access, kind.view));
    const settled = await Promise.allSettled(allowed.map((kind) => queryClient.fetchQuery({
      queryKey: ["command-search", sessionScopeKey(access), kind.view, query.toLowerCase()],
      queryFn: () => kind.find(access, query, signal),
      staleTime: 30_000,
      retry: false,
    })));
    return settled.flatMap((result) => (result.status === "fulfilled" ? result.value : []));
  }, [access, queryClient]);
}
