import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { peopleJoinsKeys, peopleJoinsLastRunQuery, peopleJoinsQuery } from "./queries";
import {
  importPeopleJoinsScreening,
  importPeopleJoinsTraining,
  runPeopleJoinsChecks,
  type PeopleJoinsImportFile,
  type PeopleJoinsStatus,
  type TrainingCsvSource,
} from "./transport";

/** The People joins read and its three writes: a screening file, a training file and a run of the checks. */
export function usePeopleJoins(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const statusKey = peopleJoinsKeys.status(access);
  const status = useQuery(peopleJoinsQuery(access));
  const lastRun = useQuery(peopleJoinsLastRunQuery(access));

  /** Writes a returned record into the status it belongs to; the status is the one list the Connectors register reads too. */
  function remember(change: (current: PeopleJoinsStatus) => PeopleJoinsStatus) {
    queryClient.setQueryData<PeopleJoinsStatus>(statusKey, (current) => (current ? change(current) : current));
  }

  /** Reads the status again for what the server derives from a write: the health, and which files the latest run read. */
  function rereadStatus() {
    void queryClient.invalidateQueries({ queryKey: statusKey, exact: true });
  }

  const importScreening = useMutation({
    mutationFn: (upload: PeopleJoinsImportFile) => importPeopleJoinsScreening(access, upload),
    onSuccess: (latest) => {
      remember((current) => ({ ...current, latestScreeningImport: latest }));
      rereadStatus();
    },
  });
  const importTraining = useMutation({
    mutationFn: ({ upload, sourceKind }: { upload: PeopleJoinsImportFile; sourceKind: TrainingCsvSource }) =>
      importPeopleJoinsTraining(access, upload, sourceKind),
    onSuccess: (latest) => {
      remember((current) => ({ ...current, latestTrainingImport: latest }));
      rereadStatus();
    },
  });
  const run = useMutation({
    mutationFn: () => runPeopleJoinsChecks(access),
    onSuccess: (result) => {
      queryClient.setQueryData(peopleJoinsKeys.lastRun(access), result);
      // A run reads the latest file of each kind; the status read again confirms it, with the health the run left.
      remember((current) => ({ ...current, latestRun: result.run, importsAfterLatestRun: [] }));
      rereadStatus();
    },
  });

  return { status, lastRun: lastRun.data, importScreening, importTraining, run };
}
