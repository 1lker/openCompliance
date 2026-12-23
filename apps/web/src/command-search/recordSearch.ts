import { i18n } from "../i18n";
import { testTitle } from "../i18n/testTitles";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import { accessReviewsHref } from "../access-reviews/route";
import { listAccessReviews } from "../access-reviews/transport";
import { loadCheckPage, type WorkspaceAccess } from "../api";
import { listControlsPage } from "../controls/transport";
import { evidencePageSearch, openCheckSearch } from "../evidence/route";
import { buildFindingsRouteSearch } from "../external-findings/helpers";
import { listExternalFindings } from "../external-findings/transport";
import { incidentPeekHref, parseIncidentsRegisterRoute } from "../incidents/route";
import { listIncidents } from "../incidents/transport";
import { loadMyWork, workGroupKeys, workItemHref, workItemKey, type WorkKind } from "../my-work/transport";
import { parsePeopleRoute, peopleHref } from "../people-register/route";
import { listPeople } from "../people-register/transport";
import { listPolicies } from "../policies/transport";
import { policyRecordHref } from "../policies/policyRoute";
import { listRisks } from "../risk-register/transport";
import { riskPeekHref } from "../risk-register/route";
import { hrefForViewSearch } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { fold, type RecordCommand } from "../ui/CommandMenu";
import { personName } from "../ui/personName";
import { listVendors } from "../vendors/transport";
import { parseVendorRoute, vendorPeekHref } from "../vendors/route";
import { viewIcons } from "../workspace-nav";
import { meets, TEAM_QUEUE_REQUIRES } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { groupRecent, useRecentKey } from "./recent";
import { STALE_TIME } from "../shared/queryTiming";

const t = i18n.getFixedT(null, "shell-home");

/** How many records of one kind the command menu lists; the register's own search holds the rest. */
const PER_KIND = 4;

/** The kinds of My work that are tasks of their own; the rest name a record that the menu finds under its register. */
const TASK_KINDS: readonly WorkKind[] = ["ad_hoc_task", "remediation_task"];

type Kind = {
  view: "controls" | "risk-register" | "policies" | "vendors" | "evidence" | "people" | "incidents" | "findings" | "access-reviews" | "my-work";
  group: string;
  find: (access: WorkspaceAccess, query: string, signal: AbortSignal) => Promise<RecordCommand[]>;
};

const kinds: readonly Kind[] = [
  {
    view: "controls",
    get group() { return t("nav.controls"); },
    find: async (access, query, signal) => {
      const page = await listControlsPage(access, { q: query }, signal);
      return page.controls.slice(0, PER_KIND).map((control) => ({
        id: `record:control:${control.id}`,
        label: control.title,
        get group() { return t("nav.controls"); },
        icon: viewIcons.controls,
        hint: control.requirementRefs?.slice(0, 2).join(" · ") || undefined,
        href: hrefForViewSearch(`?view=controls&peek=control:${encodeURIComponent(control.id)}`),
      }));
    },
  },
  {
    view: "risk-register",
    get group() { return t("nav.risks"); },
    find: async (access, query, signal) => {
      const page = await listRisks(access, null, signal, query);
      return page.items.slice(0, PER_KIND).map((risk) => ({
        id: `record:risk:${risk.id}`,
        label: risk.title,
        get group() { return t("nav.risks"); },
        icon: viewIcons["risk-register"],
        href: riskPeekHref(risk.id),
      }));
    },
  },
  {
    view: "policies",
    get group() { return t("nav.policies"); },
    find: async (access, query, signal) => {
      const page = await listPolicies(access, null, signal, query);
      return page.items.slice(0, PER_KIND).map((policy) => ({
        id: `record:policy:${policy.id}`,
        label: policy.title,
        get group() { return t("nav.policies"); },
        icon: viewIcons.policies,
        href: policyRecordHref(policy.id),
      }));
    },
  },
  {
    view: "vendors",
    get group() { return t("nav.vendors"); },
    find: async (_access, query, signal) => {
      const page = await listVendors({ view: "all", search: query }, null, signal);
      const route = parseVendorRoute("");
      return page.vendors.slice(0, PER_KIND).map((vendor) => ({
        id: `record:vendor:${vendor.id}`,
        label: vendor.name,
        get group() { return t("nav.vendors"); },
        icon: viewIcons.vendors,
        hint: vendor.service || undefined,
        href: vendorPeekHref(route, vendor.id),
      }));
    },
  },
  {
    view: "evidence",
    get group() { return t("nav.evidence"); },
    find: async (access, query, signal) => {
      const page = await loadCheckPage({ search: query }, signal);
      if (!page.access || !sameMemberScope(access, page.access)) return [];
      return page.checks.slice(0, PER_KIND).map((check) => ({
        id: `record:evidence:${check.id}`,
        label: testTitle(check.title),
        get group() { return t("nav.evidence"); },
        icon: viewIcons.evidence,
        hint: check.repository,
        href: hrefForViewSearch(openCheckSearch(evidencePageSearch(null), check)),
      }));
    },
  },
  {
    view: "people",
    get group() { return t("nav.people"); },
    find: async (access, query, signal) => {
      const route = parsePeopleRoute(new URLSearchParams({ q: query, status: "all" }).toString());
      const page = await listPeople(access, route, signal);
      return page.people.slice(0, PER_KIND).map((person) => ({
        id: `record:person:${person.id}`,
        label: personName(person),
        get group() { return t("nav.people"); },
        hint: person.department ?? undefined,
        // People resolves a peek from the current page only. Keep the matching page in view.
        href: peopleHref({ ...route, peek: person.id }),
      }));
    },
  },
  {
    view: "incidents",
    get group() { return t("nav.incidents"); },
    find: async (access, query, signal) => {
      const page = await listIncidents(access, { search: query }, signal);
      const route = parseIncidentsRegisterRoute("");
      return page.incidents.slice(0, PER_KIND).map((incident) => ({
        id: `record:incident:${incident.id}`,
        label: incident.title,
        get group() { return t("nav.incidents"); },
        icon: viewIcons.incidents,
        href: incidentPeekHref(route, incident.id),
      }));
    },
  },
  {
    view: "findings",
    get group() { return t("states.findings"); },
    find: async (access, query, signal) => {
      const page = await listExternalFindings({ q: query }, signal);
      if (!page.access || !sameMemberScope(access, page.access)) return [];
      if (page.findings.some((finding) => finding.workspaceId !== access.workspaceId)) return [];
      return page.findings.slice(0, PER_KIND).map((finding) => ({
        id: `record:finding:${finding.id}`,
        label: finding.title,
        get group() { return t("states.findings"); },
        icon: viewIcons.audits,
        href: hrefForViewSearch(buildFindingsRouteSearch({ peekId: finding.id })),
      }));
    },
  },
  {
    view: "access-reviews",
    get group() { return t("nav.accessReviews"); },
    // The API has no search: like the register's own field, this matches the reviews of each list's newest page.
    find: async (access, query, signal) => {
      const words = fold(query).split(/\s+/);
      const pages = await Promise.all([
        listAccessReviews(access, "in_review", null, signal),
        listAccessReviews(access, "completed", null, signal),
      ]);
      return pages.flatMap((page) => page.items)
        .filter((review) => words.every((word) => fold(review.systemName).includes(word)))
        .slice(0, PER_KIND)
        .map((review) => ({
          id: `record:access-review:${review.id}`,
          label: review.systemName,
          get group() { return t("nav.accessReviews"); },
          icon: viewIcons["access-reviews"],
          hint: personName(review.reviewer),
          href: accessReviewsHref({ status: review.status, reviewId: review.id }),
        }));
    },
  },
  {
    view: "my-work",
    get group() { return t("nav.myWork"); },
    find: async (access, query, signal) => {
      const work = await loadMyWork(access, signal, {
        q: query,
        kinds: TASK_KINDS,
        scope: meets(access, TEAM_QUEUE_REQUIRES) ? "everyone" : "mine",
      });
      return workGroupKeys.flatMap((key) => work.groups[key].items).slice(0, PER_KIND).map((item) => ({
        id: `record:task:${workItemKey(item)}`,
        label: item.title,
        get group() { return t("nav.myWork"); },
        icon: viewIcons["my-work"],
        hint: item.owner ? personName(item.owner) : undefined,
        href: workItemHref(item, access),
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
      staleTime: STALE_TIME.short,
      retry: false,
    })));
    const records = settled.flatMap((result) => (result.status === "fulfilled" ? result.value : []));
    return groupRecent(recentKey, records);
  }, [access, queryClient, recentKey]);
}
