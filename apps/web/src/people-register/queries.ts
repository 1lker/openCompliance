import { keepPreviousData, queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import {
  listMyTrainings,
  listPeople,
  listTrainings,
  readTraining,
  type PeopleQuery,
  type TrainingDetail,
} from "./transport";

/** Query keys of the People page and of a member's own trainings, all scoped to the signed-in session. */
export const peopleKeys = {
  all: (access: WorkspaceAccess) => ["people-register", ...sessionScopeKey(access)] as const,
  people: (access: WorkspaceAccess) => [...peopleKeys.all(access), "people"] as const,
  peoplePage: (access: WorkspaceAccess, query: PeopleQuery) => [...peopleKeys.people(access), query] as const,
  trainings: (access: WorkspaceAccess) => [...peopleKeys.all(access), "trainings"] as const,
  training: (access: WorkspaceAccess, id: string) => [...peopleKeys.all(access), "training", id] as const,
  mine: (access: WorkspaceAccess) => ["my-trainings", ...sessionScopeKey(access)] as const,
};

export function peoplePageQuery(access: WorkspaceAccess, query: PeopleQuery) {
  return queryOptions({
    queryKey: peopleKeys.peoplePage(access, query),
    queryFn: ({ signal }) => listPeople(access, query, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
}

export function trainingsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: peopleKeys.trainings(access),
    queryFn: ({ signal }) => listTrainings(access, withRequestTimeout(signal)),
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
