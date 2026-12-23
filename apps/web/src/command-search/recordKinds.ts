import { i18n } from "../i18n";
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
import { sameMemberScope } from "../shared/access";
import type { RecordCommand } from "../ui/CommandMenu";
import { personName } from "../ui/personName";
import { listVendors } from "../vendors/transport";
import { parseVendorRoute, vendorPeekHref } from "../vendors/route";
import { viewIcons } from "../workspace-nav";

const t = i18n.getFixedT(null, "shell-home");

/** How many records of one kind the command menu lists; the register's own search holds the rest. */
const PER_KIND = 4;

type Kind = {
  view: "controls" | "risk-register" | "policies" | "vendors" | "evidence" | "people" | "incidents" | "findings";
  group: string;
  find: (access: WorkspaceAccess, query: string, signal: AbortSignal) => Promise<RecordCommand[]>;
};

/** The registers the command menu searches. Their transports are heavy, so this file loads with the first search. */
export const recordKinds: readonly Kind[] = [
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
        label: check.title,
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
];
