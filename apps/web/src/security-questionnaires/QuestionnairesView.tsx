import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import QuestionnaireList from "./QuestionnaireList";
import QuestionnaireRecord from "./QuestionnaireRecord";
import { parseQuestionnaireRoute, questionnairesSearch } from "./route";

/** Security questionnaires under Audits: the list and the answer library, or one questionnaire when the URL names it. */
export default function QuestionnairesView({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = parseQuestionnaireRoute(search);
  return route.questionnaireId ? (
    <QuestionnaireRecord
      key={route.questionnaireId}
      access={access}
      questionnaireId={route.questionnaireId}
      onDeclined={() => onNavigateSearch(questionnairesSearch({ status: "open" }), { replace: true })}
      onAccessChange={onAccessChange}
    />
  ) : (
    <QuestionnaireList access={access} route={route} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
  );
}
