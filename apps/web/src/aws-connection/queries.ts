import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import type { AwsConnection } from "./transport";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";

/** Query keys of the AWS connection, all scoped to the signed-in session. */
export const awsConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["aws-connection", ...sessionScopeKey(access)] as const,
  organizationAccounts: (access: WorkspaceAccess) => ["aws-organization-accounts", ...sessionScopeKey(access)] as const,
};

/** While a run holds the lease the connection is read again, so its results appear when it ends. */
export function awsRunRefetchInterval(connection: AwsConnection | undefined): number | false {
  return connection?.running ? REVALIDATE_INTERVAL_MS : false;
}
