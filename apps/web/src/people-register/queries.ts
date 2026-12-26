import { keepPreviousData, queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import {
  listMyTrainings,
  listPeople,
  listTrainings,
  readPersonRecord,
  readPersonTrainingRecords,
  readTraining,
  type PeopleQuery,
  type TrainingDetail,
} from "./transport";
import { listPastAccounts, listSystemAccounts, readAccountHistory, type PastAccountsQuery, type SystemAccountsQuery } from "./accountsTransport";
import { listStatements } from "./computerStatements";
import { listDevices, listMyDevices, type DevicesQuery } from "./devicesTransport";
import { listSourceAccounts, readPeopleSource, type SourceAccountsQuery } from "./sourceTransport";
import { listLeaverVendors, listOffboarding, type OffboardingQuery, type OffboardingRecord } from "./offboardingTransport";
import { listNewHires, readNewHire, type NewHirePage, type NewHireQuery, type NewHireRecord, type NewHireSteps } from "./newHiresTransport";
import { STALE_TIME } from "../shared/queryTiming";

/** Query keys of the People page and of a member's own trainings, all scoped to the signed-in session. */
export const peopleKeys = {
  all: (access: WorkspaceAccess) => ["people-register", ...sessionScopeKey(access)] as const,
  chart: (access: WorkspaceAccess) => [...peopleKeys.all(access), "org-chart"] as const,
  people: (access: WorkspaceAccess) => [...peopleKeys.all(access), "people"] as const,
  peoplePage: (access: WorkspaceAccess, query: PeopleQuery) => [...peopleKeys.people(access), query] as const,
  person: (access: WorkspaceAccess, id: string) => [...peopleKeys.people(access), "record", id] as const,
  trainings: (access: WorkspaceAccess) => [...peopleKeys.all(access), "trainings"] as const,
  training: (access: WorkspaceAccess, id: string) => [...peopleKeys.all(access), "training", id] as const,
  trainingRecords: (access: WorkspaceAccess, personId: string) => [...peopleKeys.all(access), "training-records", personId] as const,
  mine: (access: WorkspaceAccess) => ["my-trainings", ...sessionScopeKey(access)] as const,
  leavers: (access: WorkspaceAccess) => [...peopleKeys.all(access), "leavers"] as const,
  leaversPage: (access: WorkspaceAccess, query: OffboardingQuery) => [...peopleKeys.leavers(access), query] as const,
  leaverVendors: (access: WorkspaceAccess, id: string) => [...peopleKeys.all(access), "leaver-vendors", id] as const,
  newHires: (access: WorkspaceAccess) => [...peopleKeys.all(access), "new-hires"] as const,
  newHiresPage: (access: WorkspaceAccess, query: NewHireQuery) => [...peopleKeys.newHires(access), query] as const,
  newHire: (access: WorkspaceAccess, id: string) => [...peopleKeys.all(access), "new-hire", id] as const,
  accountsPage: (access: WorkspaceAccess, query: SystemAccountsQuery) => [...peopleKeys.all(access), "accounts", query] as const,
  pastAccounts: (access: WorkspaceAccess, query: PastAccountsQuery) => [...peopleKeys.all(access), "past-accounts", query] as const,
  accountHistory: (access: WorkspaceAccess, id: string) => [...peopleKeys.all(access), "account-history", id] as const,
  devices: (access: WorkspaceAccess) => [...peopleKeys.all(access), "devices"] as const,
  devicesPage: (access: WorkspaceAccess, query: DevicesQuery) => [...peopleKeys.devices(access), query] as const,
  statements: (access: WorkspaceAccess) => [...peopleKeys.all(access), "computer-statements"] as const,
  statementsPage: (access: WorkspaceAccess, query: { person: string | null; page: number }) => [...peopleKeys.statements(access), query] as const,
  source: (access: WorkspaceAccess) => [...peopleKeys.all(access), "source"] as const,
  sourceAccounts: (access: WorkspaceAccess, query: SourceAccountsQuery) => [...peopleKeys.all(access), "source-accounts", query] as const,
  myDevices: (access: WorkspaceAccess) => ["my-devices", ...sessionScopeKey(access)] as const,
};

export function accountsPageQuery(access: WorkspaceAccess, query: SystemAccountsQuery) {
  return queryOptions({
    queryKey: peopleKeys.accountsPage(access, query),
    queryFn: ({ signal }) => listSystemAccounts(access, query, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
}

export function pastAccountsQuery(access: WorkspaceAccess, query: PastAccountsQuery) {
  return queryOptions({
    queryKey: peopleKeys.pastAccounts(access, query),
    queryFn: ({ signal }) => listPastAccounts(access, query, withRequestTimeout(signal)),
    // Another month's entries would stand under this month's name.
    placeholderData: (previous, before) => (before?.queryKey.at(-1) as PastAccountsQuery | undefined)?.month === query.month ? previous : undefined,
  });
}

export function accountHistoryQuery(access: WorkspaceAccess, historyId: string) {
  return queryOptions({
    queryKey: peopleKeys.accountHistory(access, historyId),
    queryFn: ({ signal }) => readAccountHistory(access, historyId, withRequestTimeout(signal)),
  });
}

export function devicesPageQuery(access: WorkspaceAccess, query: DevicesQuery) {
  return queryOptions({
    queryKey: peopleKeys.devicesPage(access, query),
    queryFn: ({ signal }) => listDevices(access, query, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
}

/** What people stated about their own computers; `person` narrows it to one. */
export function statementsPageQuery(access: WorkspaceAccess, query: { person: string | null; page: number }) {
  return queryOptions({
    queryKey: peopleKeys.statementsPage(access, query),
    queryFn: ({ signal }) => listStatements(access, query, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
}

export function peopleSourceQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: peopleKeys.source(access),
    queryFn: ({ signal }) => readPeopleSource(access, withRequestTimeout(signal)),
  });
}

export function sourceAccountsQuery(access: WorkspaceAccess, query: SourceAccountsQuery) {
  return queryOptions({
    queryKey: peopleKeys.sourceAccounts(access, query),
    queryFn: ({ signal }) => listSourceAccounts(access, query, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
}

export function myDevicesQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: peopleKeys.myDevices(access),
    queryFn: ({ signal }) => listMyDevices(access, withRequestTimeout(signal)),
    retry: false,
  });
}

export function leaversPageQuery(access: WorkspaceAccess, query: OffboardingQuery) {
  return queryOptions({
    queryKey: peopleKeys.leaversPage(access, query),
    queryFn: ({ signal }) => listOffboarding(access, query, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
}

/** The recorded vendors a leaver's list does not name yet. */
export function leaverVendorsQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: peopleKeys.leaverVendors(access, id),
    queryFn: ({ signal }) => listLeaverVendors(access, id, withRequestTimeout(signal)),
  });
}

/**
 * Writes a leaver's record the server returned after a confirmation into every loaded leavers page that lists it, and
 * refreshes the pages, whose summary and state filter the server derives from it.
 */
export function rememberLeaver(queryClient: QueryClient, access: WorkspaceAccess, record: OffboardingRecord) {
  queryClient.setQueriesData<{ records: OffboardingRecord[] }>({ queryKey: peopleKeys.leavers(access) }, (page) =>
    page ? { ...page, records: page.records.map((item) => item.id === record.id ? record : item) } : page);
  void queryClient.invalidateQueries({ queryKey: peopleKeys.leavers(access) });
}

export function newHiresPageQuery(access: WorkspaceAccess, query: NewHireQuery) {
  return queryOptions({
    queryKey: peopleKeys.newHiresPage(access, query),
    queryFn: ({ signal }) => listNewHires(access, query, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
}

export function newHirePeekQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: peopleKeys.newHire(access, id),
    queryFn: ({ signal }) => readNewHire(access, id, withRequestTimeout(signal)),
  });
}

/**
 * Writes what the server returned after a change, one checklist or how the steps are tracked, into every loaded page
 * of new hires, and refreshes the pages, whose states and counts the server derives from it.
 */
export function rememberNewHires(queryClient: QueryClient, access: WorkspaceAccess,
  saved: { record: NewHireRecord } | { steps: NewHireSteps }) {
  queryClient.setQueriesData<NewHirePage>({ queryKey: peopleKeys.newHires(access) }, (page) => {
    if (!page) return page;
    if ("steps" in saved) return { ...page, ...saved.steps };
    return { ...page, records: page.records.map((item) => item.id === saved.record.id ? saved.record : item) };
  });
  if ("record" in saved) queryClient.setQueryData(peopleKeys.newHire(access, saved.record.id), saved.record);
  void queryClient.invalidateQueries({ queryKey: peopleKeys.newHires(access) });
}

export function peoplePageQuery(access: WorkspaceAccess, query: PeopleQuery) {
  return queryOptions({
    queryKey: peopleKeys.peoplePage(access, query),
    queryFn: ({ signal }) => listPeople(access, query, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
}

export function personRecordQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: peopleKeys.person(access, id),
    queryFn: ({ signal }) => readPersonRecord(access, id, withRequestTimeout(signal)),
  });
}

export function trainingsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: peopleKeys.trainings(access),
    queryFn: ({ signal }) => listTrainings(access, withRequestTimeout(signal)),
  });
}

export function personTrainingRecordsQuery(access: WorkspaceAccess, personId: string) {
  return queryOptions({
    queryKey: peopleKeys.trainingRecords(access, personId),
    queryFn: ({ signal }) => readPersonTrainingRecords(access, personId, withRequestTimeout(signal)),
    staleTime: STALE_TIME.standard,
  });
}

export function trainingQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: peopleKeys.training(access, id),
    queryFn: ({ signal }) => readTraining(access, id, withRequestTimeout(signal)),
  });
}

export function myTrainingsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: peopleKeys.mine(access),
    queryFn: ({ signal }) => listMyTrainings(access, withRequestTimeout(signal)),
    retry: false,
  });
}

/**
 * Writes a training the server returned after a change into its record key, and refreshes the
 * training list (its counts) and the people pages (each person's training counts).
 */
export function rememberTraining(queryClient: QueryClient, access: WorkspaceAccess, detail: TrainingDetail) {
  queryClient.setQueryData(peopleKeys.training(access, detail.training.id), detail);
  void queryClient.invalidateQueries({ queryKey: peopleKeys.trainings(access), exact: true });
  void queryClient.invalidateQueries({ queryKey: peopleKeys.people(access) });
}

/** After a completion is recorded or withdrawn, or a training archived: its record, the list and the people pages. */
export function refreshTraining(queryClient: QueryClient, access: WorkspaceAccess, id: string) {
  void queryClient.invalidateQueries({ queryKey: peopleKeys.training(access, id), exact: true });
  void queryClient.invalidateQueries({ queryKey: peopleKeys.trainings(access), exact: true });
  void queryClient.invalidateQueries({ queryKey: peopleKeys.people(access) });
}
