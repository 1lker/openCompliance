import { queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { readAnswerImport, readQuestionnaire, type QuestionnaireDetail, type SecurityQuestionnaireStatus } from "./transport";

/** Query keys of security questionnaires and the answer library, all scoped to the signed-in session. */
export const questionnaireKeys = {
  all: (access: WorkspaceAccess) => ["security-questionnaires", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess, status: SecurityQuestionnaireStatus) =>
    [...questionnaireKeys.all(access), "list", status] as const,
  detail: (access: WorkspaceAccess, id: string) => [...questionnaireKeys.all(access), "detail", id] as const,
  answers: (access: WorkspaceAccess) => [...questionnaireKeys.all(access), "answers"] as const,
  answerSearch: (access: WorkspaceAccess, q: string) => [...questionnaireKeys.answers(access), "list", q] as const,
  /** One page of library answers for the answer drawer's picker; a plain query, so it never shares the paged list's key. */
  answerPick: (access: WorkspaceAccess, q: string) => [...questionnaireKeys.answers(access), "pick", q] as const,
  answerImport: (access: WorkspaceAccess, id: string) => [...questionnaireKeys.answers(access), "import", id] as const,
};

export function questionnaireQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: questionnaireKeys.detail(access, id),
    queryFn: ({ signal }) => readQuestionnaire(access, id, withRequestTimeout(signal)),
  });
}

/** An import into the library and what undoing it would do; read anew each time, because every edit of an answer changes that. */
export function answerImportQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: questionnaireKeys.answerImport(access, id),
    queryFn: ({ signal }) => readAnswerImport(access, id, withRequestTimeout(signal)),
    staleTime: 0,
    gcTime: 0,
  });
}

/**
 * Writes a questionnaire the server returned after a change into its record key, and refreshes the two
 * lists whose rows show its progress or may gain or lose it.
 */
export function rememberQuestionnaire(queryClient: QueryClient, access: WorkspaceAccess, detail: QuestionnaireDetail) {
  const key = questionnaireKeys.detail(access, detail.questionnaire.id);
  // A read that started before the change would put the earlier answers back when it arrives.
  void queryClient.cancelQueries({ queryKey: key, exact: true });
  queryClient.setQueryData(key, detail);
  void queryClient.invalidateQueries({ queryKey: questionnaireKeys.list(access, "open"), exact: true });
  void queryClient.invalidateQueries({ queryKey: questionnaireKeys.list(access, "completed"), exact: true });
}

/** The library changed: every search of it may now list different answers. */
export function refreshAnswers(queryClient: QueryClient, access: WorkspaceAccess) {
  void queryClient.invalidateQueries({ queryKey: questionnaireKeys.answers(access) });
}

/** Where answers came from was corrected: open questionnaires that took one show it. */
export function refreshQuestionnaires(queryClient: QueryClient, access: WorkspaceAccess) {
  void queryClient.invalidateQueries({ queryKey: [...questionnaireKeys.all(access), "detail"] });
}
