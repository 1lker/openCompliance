import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

/** The workspace's test catalogue. One key, so every screen that reads the whole list shares one read. */
export const testCatalogKey = (access: WorkspaceAccess) => ["test-catalog", ...sessionScopeKey(access)] as const;
