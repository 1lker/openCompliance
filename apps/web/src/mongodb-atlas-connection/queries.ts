import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadMongodbAtlasConnection, type MongodbAtlasConnection } from "./transport";

/** Query keys of the MongoDB Atlas connection, all scoped to the signed-in session. */
export const mongodbAtlasConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["mongodb-atlas-connection", ...sessionScopeKey(access)] as const,
};

/** While a run holds the lease the connection is read again, so its results appear when it ends. */
export function mongodbAtlasRunRefetchInterval(connection: MongodbAtlasConnection | undefined): number | false {
  return connection?.running ? REVALIDATE_INTERVAL_MS : false;
}

export function mongodbAtlasConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: mongodbAtlasConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadMongodbAtlasConnection(access, signal),
    refetchInterval: (query) => mongodbAtlasRunRefetchInterval(query.state.data),
  });
}
