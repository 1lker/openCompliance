import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import { loadCheckPage, type WorkspaceAccess } from "../api";
import { listControlsPage } from "../controls/transport";
import { evidencePageSearch, openCheckSearch } from "../evidence/route";
import { buildFindingsRouteSearch } from "../external-findings/helpers";
import { listExternalFindings } from "../external-findings/transport";
import { incidentPeekHref, parseIncidentsRegisterRoute } from "../incidents/route";
import { listIncidents } from "../incidents/transport";
import { parsePeopleRoute, peopleHref } from "../people-register/route";
import { listPeople } from "../people-register/transport";
import { listPolicies } from "../policies/transport";
import { policyRecordHref } from "../policies/policyRoute";
import { listRisks } from "../risk-register/transport";
import { riskPeekHref } from "../risk-register/route";
import { hrefForViewSearch } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import type { RecordCommand } from "../ui/CommandMenu";
import { personName } from "../ui/personName";
import { listVendors } from "../vendors/transport";
import { parseVendorRoute, vendorPeekHref } from "../vendors/route";
import { viewIcons } from "../workspace-nav";
import { isRoleRestricted } from "../workspace-session/selectors";
import { groupRecent, useRecentKey } from "./recent";

/** How many records of one kind the command menu lists; the register's own search holds the rest. */
const PER_KIND = 4;

type Kind = {
  view: "controls" | "risk-register" | "policies" | "vendors" | "evidence" | "people" | "incidents" | "findings";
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
  {
    view: "evidence",
    group: "Evidence",
    find: async (access, query, signal) => {
      const page = await loadCheckPage({ search: query }, signal);
      if (!page.access || !sameMemberScope(access, page.access)) return [];
      return page.checks.slice(0, PER_KIND).map((check) => ({
        id: `record:evidence:${check.id}`,
        label: check.title,
        group: "Evidence",
        icon: viewIcons.evidence,
        hint: check.repository,
        href: hrefForViewSearch(openCheckSearch(evidencePageSearch(null), check)),
      }));
    },
  },
  {
    view: "people",
    group: "People",
    find: async (access, query, signal) => {
      const route = parsePeopleRoute(new URLSearchParams({ q: query, status: "all" }).toString());
      const page = await listPeople(access, route, signal);
      return page.people.slice(0, PER_KIND).map((person) => ({
        id: `record:person:${person.id}`,
        label: personName(person),
        group: "People",
        hint: person.department ?? undefined,
        // People resolves a peek from the current page only. Keep the matching page in view.
        href: peopleHref({ ...route, peek: person.id }),
      }));
    },
  },
  {
    view: "incidents",
    group: "Incidents",
    find: async (access, query, signal) => {
      const page = await listIncidents(access, { search: query }, signal);
      const route = parseIncidentsRegisterRoute("");
      return page.incidents.slice(0, PER_KIND).map((incident) => ({
        id: `record:incident:${incident.id}`,
        label: incident.title,
        group: "Incidents",
        icon: viewIcons.incidents,
        href: incidentPeekHref(route, incident.id),
      }));
    },
  },
  {
    view: "findings",
    group: "Findings",
    find: async (access, query, signal) => {
      const page = await listExternalFindings({ q: query }, signal);
      if (!page.access || !sameMemberScope(access, page.access)) return [];
      if (page.findings.some((finding) => finding.workspaceId !== access.workspaceId)) return [];
      return page.findings.slice(0, PER_KIND).map((finding) => ({
        id: `record:finding:${finding.id}`,
        label: finding.title,
        group: "Findings",
        icon: viewIcons.audits,
        href: hrefForViewSearch(buildFindingsRouteSearch({ peekId: finding.id })),
      }));
    },
  },
];

/**
 * Record search for the command menu: asks each register the member may open for records matching the
 * typed words, through the same list endpoints and `q` / `search` parameters the registers' own search boxes use, and
 * lists a few of each kind under its register's name. A kind that fails or is refused is left out; the pages and
 * commands still show. Answers are cached per session scope for half a minute, so retyping a word does not ask again.
 */
export function useRecordSearch(access: WorkspaceAccess | undefined) {
  const queryClient = useQueryClient();
  const recentKey = useRecentKey(access);
  return useCallback(async (query: string, signal: AbortSignal): Promise<RecordCommand[]> => {
    if (!access || !recentKey) return [];
    const allowed = kinds.filter((kind) => !isRoleRestricted(access, kind.view));
    const settled = await Promise.allSettled(allowed.map((kind) => queryClient.fetchQuery({
      queryKey: ["command-search", sessionScopeKey(access), kind.view, query.toLowerCase()],
      queryFn: ({ signal: scopeSignal }) => kind.find(access, query, withRequestTimeout(AbortSignal.any([scopeSignal, signal]))),
      staleTime: 30_000,
      retry: false,
    })));
    const records = settled.flatMap((result) => (result.status === "fulfilled" ? result.value : []));
    return groupRecent(recentKey, records);
  }, [access, queryClient, recentKey]);
}
