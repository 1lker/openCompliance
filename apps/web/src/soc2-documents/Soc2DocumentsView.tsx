import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import DocumentList from "./DocumentList";
import DocumentRecord from "./DocumentRecord";
import { parseSoc2DocumentsRoute } from "./route";

/** The SOC 2 documents management writes and signs, under Audits: the list, or one document when the URL names it. */
export default function Soc2DocumentsView({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = parseSoc2DocumentsRoute(search);
  return route.documentId ? (
    <DocumentRecord key={route.documentId} access={access} documentId={route.documentId} revision={route.revision} tab={route.tab}
      onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
  ) : (
    <DocumentList access={access} page={route.page} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
  );
}
