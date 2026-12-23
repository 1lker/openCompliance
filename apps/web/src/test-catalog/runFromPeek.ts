import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import type { TestCatalogEntry } from "./transport";

/** A manual run collects the connector's selected resources, just like the action on its page. */
export async function runFromPeek(access: WorkspaceAccess, provider: TestCatalogEntry["provider"]) {
  switch (provider) {
    case "github":
      await (await import("../github-connection/testResults")).runSettingsTests(access, withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS));
      break;
    case "slack":
      await (await import("../slack-connection/transport")).runSlackTests();
      break;
    case "google_workspace":
      await (await import("../google-workspace/transport")).requestGoogleWorkspaceRun(access, withRequestTimeout());
      break;
    case "people_joins":
      await (await import("../people-joins/transport")).runPeopleJoinsChecks(access);
      break;
    case "email_domain":
      await (await import("../email-domains/transport")).runEmailDomains(access);
      break;
    case "gitlab":
      await (await import("../gitlab-connection/transport")).runGitlabCollection(access);
      break;
    case "jumpcloud":
      await (await import("../jumpcloud-connection/transport")).runJumpcloudTests();
      break;
    case "azure_devops":
      await (await import("../azure-devops-connection/transport")).runAzureDevOpsNow(access);
      break;
    case "bitbucket":
      await (await import("../bitbucket-connection/transport")).runBitbucketCollection(access);
      break;
    case "azure":
    case "entra":
    case "google_cloud":
    case "digitalocean":
    case "mongodb_atlas":
    case "render":
      await requestControlPayload(`/api/connectors/${provider.replaceAll("_", "-")}/runs`, access, { method: "POST" });
      break;
    default:
      await requestControlPayload(`/api/connectors/${provider.replaceAll("_", "-")}/runs`, access, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
      });
  }
}

/** Whether the GitHub run that Run again started still reads pull requests: it goes on after the request has answered. */
export async function isGitHubRunning(signal: AbortSignal) {
  const { readSummary } = await import("../GitHubSchedule");
  return (await readSummary(withRequestTimeout(signal))).running;
}
