import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { listPeople, type RegisterPerson } from "./transport";
import { peopleKeys } from "./queries";
import type { components } from "../generated/schema";

export type ChartPerson = components["schemas"]["OrgChartPerson"];

function isDirectoryId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isChartPerson(value: unknown): value is ChartPerson {
  return isRecord(value) && isDirectoryId(value.id) && isNonBlankString(value.displayName)
    && (value.managerId === null ? value.managerName === null && value.managerEmail === null
      : isDirectoryId(value.managerId) && isNonBlankString(value.managerName)
        && (value.managerEmail === null || isNonBlankString(value.managerEmail)))
    && (value.department === null || isNonBlankString(value.department))
    && (value.email === null || isNonBlankString(value.email))
    && isNonNegativeSafeInteger(value.page) && value.page > 0;
}

async function readChart(access: WorkspaceAccess, q: string, page: number, signal: AbortSignal) {
  const params = new URLSearchParams({ page: String(page) });
  if (q) params.set("q", q);
  const response = await fetch(`/api/program/people/org-chart?${params}`, { signal, cache: "no-store" });
  const data: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(data), data);
  if (!isRecord(data) || !isRecord(data.access)
    || !sameMemberScope(data.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  if (typeof data.hasMore !== "boolean" || !Array.isArray(data.people) || !data.people.every(isChartPerson)) throw new Error("Invalid organisation chart");
  return { groups: chartTeams(data.people), count: data.people.length, hasMore: data.hasMore };
}

export function orgChartQuery(access: WorkspaceAccess, q: string, page: number) {
  return queryOptions({
    queryKey: [...peopleKeys.chart(access), q, page] as const,
    queryFn: ({ signal }) => readChart(access, q, page, withRequestTimeout(signal)),
  });
}

type Team = {
  manager: { id: string; displayName: string; email: string | null } | null;
  departments: Map<string | null, ChartPerson[]>;
  count: number;
};

function chartTeams(people: ChartPerson[]) {
  const teams = new Map<string | null, Team>();
  for (const person of people) {
    const key = person.managerId;
    let team = teams.get(key);
    if (!team) {
      const manager = key && person.managerName
        ? { id: key, displayName: person.managerName, email: person.managerEmail } : null;
      team = { manager, departments: new Map(), count: 0 };
      teams.set(key, team);
    }
    const department = person.department?.trim() || null;
    const reports = team.departments.get(department) ?? [];
    reports.push(person);
    team.departments.set(department, reports);
    team.count++;
  }
  return Array.from(teams.values());
}

export type TreePerson = Pick<RegisterPerson, "id" | "displayName" | "email" | "department" | "manager" | "memberRole"> & {
  page: number;
};

/** The active register already returns each reporting line, role and the page for the record
 * link. Join all pages before drawing branches so a later manager never appears unassigned. */
export function organisationQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: [...peopleKeys.chart(access), "tree"] as const,
    queryFn: async ({ signal }) => {
      const directory = new Map<string, TreePerson>();
      for (let page = 1; ; page++) {
        const result = await listPeople(access, { page, status: "active", q: "", group: null, overdue: false }, withRequestTimeout(signal));
        for (const { id, displayName, department, email, manager, memberRole } of result.people) {
          directory.set(id, { id, displayName, department, email, manager, memberRole, page });
        }
        if (!result.people.length || page * result.pageSize >= result.total) break;
      }
      return [...directory.values()];
    },
  });
}

/** A root with reports heads a tree. A person with neither an active manager nor reports
 * waits in the unassigned lane. No directory order or single chief executive is assumed. */
export function reportingLines(people: TreePerson[]) {
  const reports = new Map<string, TreePerson[]>();
  const directory = new Map(people.map(person => [person.id, person]));
  const roots: TreePerson[] = [];
  for (const person of people) {
    const manager = person.manager && directory.get(person.manager.id);
    if (!manager) {
      roots.push(person);
      continue;
    }
    const team = reports.get(manager.id) ?? [];
    team.push(person);
    reports.set(manager.id, team);
  }
  const byDepartment = (a: TreePerson, b: TreePerson) =>
    (a.department ?? "").localeCompare(b.department ?? "") || a.displayName.localeCompare(b.displayName);
  for (const team of reports.values()) team.sort(byDepartment);
  roots.sort(byDepartment);
  return {
    reports,
    leaders: roots.filter(person => reports.has(person.id)),
    unassigned: roots.filter(person => !reports.has(person.id)),
  };
}
