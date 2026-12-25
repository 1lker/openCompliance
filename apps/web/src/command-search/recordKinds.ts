import { i18n } from "../i18n";
import { testTitle } from "../i18n/testTitles";
import { accessReviewsHref } from "../access-reviews/route";
import { listAccessReviews, readAccessReview, type AccessReview } from "../access-reviews/transport";
import { loadCheckPage, type WorkspaceAccess } from "../api";
import { listControlRevisions, listControlsPage } from "../controls/transport";
import { evidencePageSearch, openCheckSearch } from "../evidence/route";
import { buildFindingsRouteSearch } from "../external-findings/helpers";
import { listExternalFindings } from "../external-findings/transport";
import { incidentPeekHref, parseIncidentsRegisterRoute } from "../incidents/route";
import { listIncidents, loadIncidentDetail } from "../incidents/transport";
import { readAdHocTask } from "../my-work/adHocTasks";
import { loadMyWork, workGroupKeys, workItemHref, workItemKey, type WorkKind } from "../my-work/transport";
import { parsePeopleRoute, peopleHref } from "../people-register/route";
import { listPeople, readPersonRecord } from "../people-register/transport";
import { listPolicies, readPolicy } from "../policies/transport";
import { policyRecordHref } from "../policies/policyRoute";
import { listRisks, readRisk } from "../risk-register/transport";
import { riskPeekHref } from "../risk-register/route";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { sameMemberScope } from "../shared/access";
import { fold, type RecordCommand } from "../ui/CommandMenu";
import { personName } from "../ui/personName";
import { listVendors, loadVendor } from "../vendors/transport";
import { parseVendorRoute, vendorPeekHref } from "../vendors/route";
import { viewIcons } from "../workspace-nav";
import { meets, TEAM_QUEUE_REQUIRES } from "../workspace-session/capabilities";

const t = i18n.getFixedT(null, "shell-home");

/** How many records of one kind the command menu lists; the register's own search holds the rest. */
const PER_KIND = 4;

/** The kinds of My work that are tasks of their own; the rest name a record that the menu finds under its register. */
const TASK_KINDS: readonly WorkKind[] = ["ad_hoc_task", "remediation_task"];

type Kind = {
  /** The kind's part of a record's id in the menu, `record:<slug>:<record id>`. */
  slug: "control" | "risk" | "policy" | "vendor" | "evidence" | "person" | "incident" | "finding" | "access-review" | "task";
  view: "controls" | "risk-register" | "policies" | "vendors" | "evidence" | "people" | "incidents" | "findings" | "access-reviews" | "my-work";
  find: (access: WorkspaceAccess, query: string, signal: AbortSignal) => Promise<RecordCommand[]>;
  /**
   * One record by its id, as the server gives it to this member now; nothing when there is no longer a reason to list it.
   * It runs before the member opens anything, so it must not record a view in Activity: where the record's own route
   * does, this reads the kind's list, which records none for these requests.
   */
  read: (access: WorkspaceAccess, id: string, signal: AbortSignal) => Promise<RecordCommand | undefined>;
};

type Titled = { id: string; title: string };

const controlCommand = (control: Titled & { requirementRefs?: readonly string[] }): RecordCommand => ({
  id: `record:control:${control.id}`,
  label: control.title,
  group: t("nav.controls"),
  icon: viewIcons.controls,
  hint: control.requirementRefs?.slice(0, 2).join(" · ") || undefined,
  href: hrefForViewSearch(`?view=controls&peek=control:${encodeURIComponent(control.id)}`),
});

const riskCommand = (risk: Titled): RecordCommand => ({
  id: `record:risk:${risk.id}`,
  label: risk.title,
  group: t("nav.risks"),
  icon: viewIcons["risk-register"],
  href: riskPeekHref(risk.id),
});

const policyCommand = (policy: Titled): RecordCommand => ({
  id: `record:policy:${policy.id}`,
  label: policy.title,
  group: t("nav.policies"),
  icon: viewIcons.policies,
  href: policyRecordHref(policy.id),
});

const vendorCommand = (vendor: { id: string; name: string; service?: string | null }): RecordCommand => ({
  id: `record:vendor:${vendor.id}`,
  label: vendor.name,
  group: t("nav.vendors"),
  icon: viewIcons.vendors,
  hint: vendor.service || undefined,
  href: vendorPeekHref(parseVendorRoute(""), vendor.id),
});

const checkCommand = (check: Titled & { repository: string }): RecordCommand => ({
  id: `record:evidence:${check.id}`,
  label: testTitle(check.title),
  group: t("nav.evidence"),
  icon: viewIcons.evidence,
  hint: check.repository,
  href: hrefForViewSearch(openCheckSearch(evidencePageSearch(null), check)),
});

/** People resolves a peek from the current page only, so the link keeps the search (`q`) that lists the person. */
const personCommand = (person: { id: string; displayName: string; department?: string | null }, q: string): RecordCommand => ({
  id: `record:person:${person.id}`,
  label: personName(person),
  group: t("nav.people"),
  icon: viewIcons.people,
  hint: person.department ?? undefined,
  href: peopleHref({ ...allPeopleMatching(q), peek: person.id }),
});

const allPeopleMatching = (q: string) => parsePeopleRoute(new URLSearchParams({ q, status: "all" }).toString());

const incidentCommand = (incident: Titled): RecordCommand => ({
  id: `record:incident:${incident.id}`,
  label: incident.title,
  group: t("nav.incidents"),
  icon: viewIcons.incidents,
  href: incidentPeekHref(parseIncidentsRegisterRoute(""), incident.id),
});

const findingCommand = (finding: Titled): RecordCommand => ({
  id: `record:finding:${finding.id}`,
  label: finding.title,
  group: t("states.findings"),
  icon: viewIcons.audits,
  href: hrefForViewSearch(buildFindingsRouteSearch({ peekId: finding.id })),
});

const accessReviewCommand = (review: AccessReview): RecordCommand => ({
  id: `record:access-review:${review.id}`,
  label: review.systemName,
  group: t("nav.accessReviews"),
  icon: viewIcons["access-reviews"],
  hint: personName(review.reviewer),
  href: accessReviewsHref({ status: review.status, reviewId: review.id }),
});

/** The registers the command menu searches. Their transports are heavy, so this file loads once the menu is used. */
export const recordKinds: readonly Kind[] = [
  {
    slug: "control",
    view: "controls",
    find: async (access, query, signal) =>
      (await listControlsPage(access, { q: query }, signal)).controls.slice(0, PER_KIND).map(controlCommand),
    read: async (access, id, signal) => {
      const [latest] = (await listControlRevisions(access, id, null, signal)).revisions;
      return latest && controlCommand(latest);
    },
  },
  {
    slug: "risk",
    view: "risk-register",
    find: async (access, query, signal) =>
      (await listRisks(access, null, signal, query)).items.slice(0, PER_KIND).map(riskCommand),
    read: async (access, id, signal) => riskCommand(await readRisk(access, id, signal)),
  },
  {
    slug: "policy",
    view: "policies",
    find: async (access, query, signal) =>
      (await listPolicies(access, null, signal, query)).items.slice(0, PER_KIND).map(policyCommand),
    read: async (access, id, signal) => policyCommand((await readPolicy(access, id, signal)).policy),
  },
  {
    slug: "vendor",
    view: "vendors",
    find: async (_access, query, signal) =>
      (await listVendors({ view: "all", search: query }, null, signal)).vendors.slice(0, PER_KIND).map(vendorCommand),
    read: async (access, id, signal) => {
      // A reviewer's read of one vendor is recorded, so theirs comes from the newest page of the register.
      if (access.role !== "reviewer") return vendorCommand((await loadVendor(id, signal)).vendor);
      const vendor = (await listVendors({ view: "all", search: "" }, null, signal)).vendors.find((found) => found.id === id);
      return vendor && vendorCommand(vendor);
    },
  },
  {
    slug: "evidence",
    view: "evidence",
    find: async (access, query, signal) => {
      const page = await loadCheckPage({ search: query }, signal);
      if (!page.access || !sameMemberScope(access, page.access)) return [];
      return page.checks.slice(0, PER_KIND).map(checkCommand);
    },
    read: async (access, id, signal) => {
      // A search of the list records no view; opening the list without one does.
      const page = await loadCheckPage({ findingIds: [id], search: id }, signal);
      if (!page.access || !sameMemberScope(access, page.access)) return undefined;
      const check = page.checks.find((found) => found.id === id);
      return check && checkCommand(check);
    },
  },
  {
    slug: "person",
    view: "people",
    find: async (access, query, signal) =>
      (await listPeople(access, allPeopleMatching(query), signal)).people.slice(0, PER_KIND)
        .map((person) => personCommand(person, query)),
    read: async (access, id, signal) => {
      const { person } = await readPersonRecord(access, id, signal);
      return personCommand(person, person.displayName);
    },
  },
  {
    slug: "incident",
    view: "incidents",
    find: async (access, query, signal) =>
      (await listIncidents(access, { search: query }, signal)).incidents.slice(0, PER_KIND).map(incidentCommand),
    read: async (access, id, signal) => {
      // As for vendors: a reviewer's read of one incident is recorded.
      if (access.role !== "reviewer") return incidentCommand((await loadIncidentDetail(access, id, signal)).incident);
      // Incidents and exercises are read apart, so neither fills the other's newest page.
      const pages = await Promise.all((["exclude", "only"] as const).map((exercises) =>
        listIncidents(access, { search: "", exercises }, signal)));
      const incident = pages.flatMap((page) => page.incidents).find((found) => found.id === id);
      return incident && incidentCommand(incident);
    },
  },
  {
    slug: "finding",
    view: "findings",
    find: async (access, query, signal) => {
      const page = await listExternalFindings({ q: query }, signal);
      if (!page.access || !sameMemberScope(access, page.access)) return [];
      if (page.findings.some((finding) => finding.workspaceId !== access.workspaceId)) return [];
      return page.findings.slice(0, PER_KIND).map(findingCommand);
    },
    read: async (access, id, signal) => {
      // The list is ordered by id, so the page after all but the id's last character starts at or next to this finding.
      const page = await listExternalFindings({ after: id.slice(0, -1) }, signal);
      if (!page.access || !sameMemberScope(access, page.access)) return undefined;
      const finding = page.findings.find((found) => found.id === id && found.workspaceId === access.workspaceId);
      return finding && findingCommand(finding);
    },
  },
  {
    slug: "access-review",
    view: "access-reviews",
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
        .map(accessReviewCommand);
    },
    read: async (access, id, signal) => accessReviewCommand((await readAccessReview(access, id, signal)).review),
  },
  {
    slug: "task",
    view: "my-work",
    find: async (access, query, signal) => {
      const work = await loadMyWork(access, signal, {
        q: query,
        kinds: TASK_KINDS,
        scope: meets(access, TEAM_QUEUE_REQUIRES) ? "everyone" : "mine",
      });
      return workGroupKeys.flatMap((key) => work.groups[key].items).slice(0, PER_KIND).map((item) => ({
        id: `record:task:${workItemKey(item)}`,
        label: item.title,
        group: t("nav.myWork"),
        icon: viewIcons["my-work"],
        hint: item.owner ? personName(item.owner) : undefined,
        href: workItemHref(item, access),
      }));
    },
    // Only a free-form task has an address of its own (`peek=ad_hoc_task:<id>`), so only those are remembered.
    read: async (_access, key, signal) => {
      const task = await readAdHocTask(key.slice(key.indexOf(":") + 1), signal);
      return task.closedAt === null ? {
        id: `record:task:${key}`,
        label: task.title,
        group: t("nav.myWork"),
        icon: viewIcons["my-work"],
        hint: personName(task.owner),
        href: workspaceHref("my-work", { peek: key }),
      } : undefined;
    },
  },
];
