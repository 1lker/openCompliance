import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { peopleKeys } from "./queries";
import type { RegisterPerson } from "./transport";

export type ChartPerson = Pick<RegisterPerson, "id" | "displayName" | "department" | "email"> & {
  managerId: string | null;
  page: number;
};

function isDirectoryId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isChartPerson(value: unknown): value is ChartPerson {
  return isRecord(value) && isDirectoryId(value.id) && isNonBlankString(value.displayName)
    && (value.managerId === null || isDirectoryId(value.managerId))
    && (value.department === null || isNonBlankString(value.department))
    && (value.email === null || isNonBlankString(value.email))
    && isNonNegativeSafeInteger(value.page) && value.page > 0;
}

async function readChart(access: WorkspaceAccess, signal: AbortSignal): Promise<ChartPerson[]> {
  const response = await fetch("/api/program/people/org-chart", { signal, cache: "no-store" });
  const data: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(data), data);
  if (!isRecord(data) || !isRecord(data.access)
    || !sameMemberScope(data.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  if (!Array.isArray(data.people) || !data.people.every(isChartPerson)) throw new Error("Invalid organisation chart");
  return data.people;
}

export function orgChartQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: [...peopleKeys.all(access), "org-chart"] as const,
    queryFn: ({ signal }) => readChart(access, withRequestTimeout(signal)),
  });
}

type Team = {
  manager: ChartPerson | null;
  departments: Map<string | null, ChartPerson[]>;
  count: number;
};

/** Group direct reports once, even if the directory contains a cycle. Resolve managers before filtering. */
export function chartTeams(people: ChartPerson[], search: string) {
  const byId = new Map(people.map((person) => [person.id, person]));
  const teams = new Map<string | null, Team>();
  const term = search.trim().toLowerCase();
  let count = 0;
  for (const person of people) {
    const manager = person.managerId ? byId.get(person.managerId) ?? null : null;
    if (term && ![person.displayName, person.email, person.department, manager?.displayName, manager?.email]
      .some((value) => value?.toLowerCase().includes(term))) continue;

    const key = manager?.id ?? null;
    let team = teams.get(key);
    if (!team) {
      team = { manager, departments: new Map(), count: 0 };
      teams.set(key, team);
    }
    const department = person.department?.trim() || null;
    const reports = team.departments.get(department) ?? [];
    reports.push(person);
    team.departments.set(department, reports);
    team.count++;
    count++;
  }
  // Follow the register's name order, including its tie-breaker for namesakes.
  const groups = people.flatMap(({ id }) => teams.get(id) ?? []);
  const unassigned = teams.get(null);
  if (unassigned) groups.push(unassigned);
  return { groups, count };
}
