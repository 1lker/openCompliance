import { workspaceHref } from "../routes/paths";
import { parsePageParam } from "../shared/pageParam";

/** `library` is the answer library; the other two list questionnaires by status. */
export type QuestionnaireTab = "open" | "completed" | "library";

/** `page` is the register's page, from 1; `q` searches the answer library. */
export type QuestionnaireRoute = { questionnaireId: string | null; status: QuestionnaireTab; page: number; q: string };

export function parseQuestionnaireRoute(search: string): QuestionnaireRoute {
  const params = new URLSearchParams(search);
  const questionnaire = params.get("questionnaire");
  const status = params.get("status");
  return {
    questionnaireId: questionnaire && /^[1-9][0-9]{0,18}$/.test(questionnaire) ? questionnaire : null,
    status: status === "completed" || status === "library" ? status : "open",
    page: parsePageParam(params.get("page")),
    q: status === "library" ? (params.get("q") ?? "").trim() : "",
  };
}

function params(next: Partial<QuestionnaireRoute>): Record<string, string> {
  const result: Record<string, string> = {};
  if (next.status && next.status !== "open") result.status = next.status;
  if (next.status === "library" && next.q) result.q = next.q;
  if (next.questionnaireId) result.questionnaire = next.questionnaireId;
  if (next.page && next.page > 1) result.page = String(next.page);
  return result;
}

/** A `?view=questionnaires` search for in-place navigation. */
export function questionnairesSearch(next: Partial<QuestionnaireRoute>): string {
  return `?${new URLSearchParams({ view: "questionnaires", ...params(next) })}`;
}

/** A linkable `/audits/questionnaires` path for `<a href>`. */
export function questionnairesHref(next: Partial<QuestionnaireRoute> = {}): string {
  return workspaceHref("questionnaires", params(next));
}
