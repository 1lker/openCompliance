import { translate } from "../i18n/securityOperations";
import type { ApiError, WorkspaceAccess } from "../api";
import { statusLabels, VULNERABILITY_SEVERITIES } from "./labels";
import type {
  Vulnerability,
  VulnerabilityListFilters,
  VulnerabilityListPage,
  VulnerabilitySort,
  VulnerabilitySummary,
} from "./types";
import { useVulnerabilityList } from "./useVulnerabilities";

export type VulnerabilitySectionKey = "past_due" | "open" | "fixed" | "accepted" | "false_positive";

/** One read of a section: the register filter that lists exactly its rows. */
type SectionPart = Pick<VulnerabilityListFilters, "status" | "timeliness">;

type SectionDefinition = {
  key: VulnerabilitySectionKey;
  label: string;
  /** Sections that need action start open and rank their rows by urgency: severity, then the nearest deadline. */
  needsAction: boolean;
  /**
   * The reads that list the section. Open is the open and in-progress vulnerabilities that are not past due, which no
   * one filter names, so it is read as due soon and within deadline.
   */
  parts: readonly SectionPart[];
  /** How many the section holds in the summary, which counts the register within its found dates only. */
  count: (summary: VulnerabilitySummary) => number;
};

/** The register's sections in need order: past its deadline, still open, then the closed states. */
export const VULNERABILITY_SECTIONS: readonly SectionDefinition[] = [
  {
    key: "past_due",
    get label() { return translate("vulnerabilities.pastDue"); },
    needsAction: true,
    parts: [{ timeliness: "open_past_due" }],
    count: (summary) => summary.openPastDue,
  },
  {
    key: "open",
    get label() { return statusLabels.open; },
    needsAction: true,
    parts: [{ timeliness: "due_soon" }, { timeliness: "within_deadline" }],
    count: (summary) => summary.open + summary.inProgress - summary.openPastDue,
  },
  {
    key: "fixed",
    get label() { return statusLabels.fixed; },
    needsAction: false,
    parts: [{ status: "fixed" }],
    count: (summary) => summary.fixedOnTime + summary.fixedLate,
  },
  {
    key: "accepted",
    get label() { return statusLabels.accepted; },
    needsAction: false,
    parts: [{ status: "accepted" }],
    count: (summary) => summary.accepted,
  },
  {
    key: "false_positive",
    get label() { return statusLabels.false_positive; },
    needsAction: false,
    parts: [{ status: "false_positive" }],
    count: (summary) => summary.falsePositive,
  },
];

/**
 * The section a vulnerability is listed and counted in. An acceptance that expired returns the vulnerability to open,
 * so it is in Past due or Open by its deadline, never in Accepted.
 */
export function vulnerabilitySectionOf(item: Vulnerability): VulnerabilitySectionKey {
  if (item.status === "fixed" || item.status === "false_positive") return item.status;
  if (item.status === "accepted" && !item.acceptanceExpired) return "accepted";
  return item.timeliness === "open_past_due" ? "past_due" : "open";
}

/** The register is split into sections only while no status or timeliness filter picks the rows. */
export function isSectionedRegister(filters: VulnerabilityListFilters): boolean {
  return !filters.status && !filters.timeliness;
}

const severityRank = (item: Vulnerability) => VULNERABILITY_SEVERITIES.indexOf(item.severity);

/** Newer first: record IDs are decimal and grow. */
function byNewest(a: Vulnerability, b: Vulnerability): number {
  return b.id.length - a.id.length || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0);
}

function byUrgency(a: Vulnerability, b: Vulnerability): number {
  return severityRank(a) - severityRank(b) || a.dueDate.localeCompare(b.dueDate) || byNewest(a, b);
}

/** The day CISA listed it; empty, which sorts before every day, when it did not. */
const listedOn = (item: Vulnerability) => item.knownExploited[0]?.addedOn ?? "";

/** Its highest EPSS score; without one it sorts after a score of zero. */
const likelihood = (item: Vulnerability) => item.exploitLikelihood?.probability ?? -1;

/** The server's orders (`ORDER BY` of each sort), to merge the reads of a section that is read in parts. */
const ORDERS: Record<VulnerabilitySort, (a: Vulnerability, b: Vulnerability) => number> = {
  urgency: byUrgency,
  newest: byNewest,
  severity_desc: (a, b) => severityRank(a) - severityRank(b) || byNewest(a, b),
  severity_asc: (a, b) => severityRank(b) - severityRank(a) || byNewest(a, b),
  due_asc: (a, b) => a.dueDate.localeCompare(b.dueDate) || byNewest(a, b),
  due_desc: (a, b) => b.dueDate.localeCompare(a.dueDate) || byNewest(a, b),
  exploited_first: (a, b) => listedOn(b).localeCompare(listedOn(a)) || byUrgency(a, b),
  likelihood_first: (a, b) => likelihood(b) - likelihood(a) || byUrgency(a, b),
};

export type VulnerabilitySection = {
  key: VulnerabilitySectionKey;
  label: string;
  needsAction: boolean;
  /** The first rows of each read, in the section's order. */
  rows: Vulnerability[];
  /**
   * How many the section holds: its rows, or the summary's count when a read has more than its first page. With a filter
   * the summary does not count (a search), a section cut short has no count to show: `null`.
   */
  count: number | null;
  /**
   * The reads that have more rows than the section shows, each with the filter that lists all of it, how many that
   * filter lists when that is known, and, in a section read in parts, the part's name ("within deadline").
   */
  more: { part: SectionPart; count: number | null; name: string | null }[];
};

/** Filters the summary does not apply: with one set, the summary cannot count a section. */
function hasUncountedFilter(filters: VulnerabilityListFilters): boolean {
  return Boolean(filters.q || filters.exploited !== undefined || filters.severity || filters.source || filters.scopeId || filters.ownerMemberId);
}

function partFilters(filters: VulnerabilityListFilters, section: SectionDefinition, part: SectionPart): VulnerabilityListFilters {
  // The section's own filter takes the place of status and timeliness, and each section reads its first page. Without a
  // chosen order the sections that need action read their most urgent rows first, so the first page holds the earliest
  // deadlines of the most severe tier however many rows it has.
  const read: VulnerabilityListFilters = { ...filters, status: undefined, timeliness: undefined, page: undefined, ...part };
  const order = filters.sort ?? (section.needsAction ? "urgency" : undefined);
  if (order) read.sort = order;
  else delete read.sort;
  return read;
}

const PARTS = VULNERABILITY_SECTIONS.flatMap((section) => section.parts.map((part) => ({ section, part })));

/**
 * Reads every section of the register on its own, with the register's other filters: the first page of each, so a
 * section's rows and count come from the server whatever page another section would be on. Each read keeps the last
 * good page across a failure and withdraws on a scope failure, as the register's one read does.
 */
export function useVulnerabilitySections(
  access: WorkspaceAccess,
  filters: VulnerabilityListFilters,
  enabled: boolean,
  onAccessChange: (error?: ApiError) => void,
) {
  const read = (index: number) => {
    const { section, part } = PARTS[index]!;
    return partFilters(filters, section, part);
  };
  // One read for each part of each section, in `PARTS` order (a fixed number of hooks).
  const reads = [
    useVulnerabilityList(access, read(0), onAccessChange, enabled),
    useVulnerabilityList(access, read(1), onAccessChange, enabled),
    useVulnerabilityList(access, read(2), onAccessChange, enabled),
    useVulnerabilityList(access, read(3), onAccessChange, enabled),
    useVulnerabilityList(access, read(4), onAccessChange, enabled),
    useVulnerabilityList(access, read(5), onAccessChange, enabled),
  ];

  const pages = reads.map((result) => result.data);
  const loaded = pages.every((page): page is VulnerabilityListPage => page !== undefined);
  const current = reads.every((result) => result.current !== undefined);
  const firstPage = pages.find((page) => page !== undefined);
  const summary = firstPage?.summary;
  const countable = !hasUncountedFilter(filters);

  const sections: VulnerabilitySection[] = loaded && summary
    ? VULNERABILITY_SECTIONS.map((section) => {
      const seen = new Set<string>();
      const rows: Vulnerability[] = [];
      const truncated: SectionPart[] = [];
      let wholeRows = 0;
      PARTS.forEach(({ section: owner, part }, index) => {
        if (owner.key !== section.key) return;
        const page = pages[index]!;
        const before = rows.length;
        for (const item of page.vulnerabilities) {
          // A read lists only its own section's rows; one that moved since (a status change) waits for the next read.
          if (vulnerabilitySectionOf(item) !== section.key || seen.has(item.id)) continue;
          seen.add(item.id);
          rows.push(item);
        }
        if (page.hasMore || page.nextBefore !== null) truncated.push(part);
        else wholeRows += rows.length - before;
      });
      // Each read comes back in the section's order; a section read in parts merges them in that same order.
      rows.sort(ORDERS[filters.sort ?? (section.needsAction ? "urgency" : "newest")]);
      const isCountKnown = truncated.length === 0 || countable;
      const count = !isCountKnown ? null : truncated.length > 0 ? Math.max(rows.length, section.count(summary)) : rows.length;
      // With one read cut short, it lists what the others did not.
      const more = truncated.map((part) => ({
        part,
        count: count !== null && truncated.length === 1 ? count - wholeRows : null,
        name: section.parts.length > 1 && part.timeliness
          ? translate(part.timeliness === "due_soon" ? "vulnerabilities.dueSoonGroup" : "vulnerabilities.withinDeadlineGroup")
          : null,
      }));
      return { key: section.key, label: section.label, needsAction: section.needsAction, rows, count, more };
    })
    : [];

  const failed = reads.filter((result) => result.failure);
  const loadedAts = reads.map((result) => result.loadedAt).filter((at): at is number => at !== undefined);
  const data: VulnerabilityListPage | undefined = loaded && firstPage && summary
    ? { access, vulnerabilities: sections.flatMap((section) => section.rows), nextBefore: null, hasMore: false, summary, exploitedList: firstPage.exploitedList, likelihoodList: firstPage.likelihoodList }
    : undefined;

  return {
    sections,
    data,
    current: current ? data : undefined,
    failure: failed[0]?.failure ?? null,
    /** When the oldest of the shown reads was loaded. */
    loadedAt: loadedAts.length === reads.length ? Math.min(...loadedAts) : undefined,
    unavailable: reads.some((result) => result.unavailable),
    retry: () => {
      for (const result of failed) result.retry();
    },
  };
}
