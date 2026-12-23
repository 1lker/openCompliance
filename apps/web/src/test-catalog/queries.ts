import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

/** The workspace's test catalogue. The connector pages share this read; Tests, Home and GitHub's page keep their own. */
export const testCatalogKey = (access: WorkspaceAccess) => ["test-catalog", ...sessionScopeKey(access)] as const;
