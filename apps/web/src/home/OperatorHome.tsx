import type { ApiError, Overview, WorkspaceAccess } from "../api";
import RecordedGitHubCoverage from "../github-connection/RecordedGitHubCoverage";
import GitHubSchedule from "../GitHubSchedule";
import { CollectionPausePlainText } from "../recovery/InstallationIdentityNotice";
import { Page } from "../ui/layout";
import { RecentChecks } from "../WorkspaceOverview";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import HomeCounts from "./HomeCounts";
import { HomeReads, HomeReadsBanner } from "./homeReads";
import HomeQueue from "./HomeQueue";
import HomeRecentActivity from "./HomeRecentActivity";
import OverduePolicyAcknowledgements from "./OverduePolicyAcknowledgements";
import SetupChecklist from "./SetupChecklist";

/**
 * The operator's Home (DESIGN pattern 4): what needs the member first, most urgent first; then coverage as tiles (check
 * results, each active framework's readiness and the next audit); then the setup checklist while a step of a first
 * audit is still to do; then the recent record. The parts that read on their own share one banner under the page
 * header, which names the ones that could not be read.
 */
export default function OperatorHome({
  access,
  sessionKey,
  overview,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  sessionKey?: string;
  overview?: Overview;
  onAccessChange: (error?: ApiError) => void;
}) {
  const isDemoWorkspace = access.workspaceId === "demo";
  return (
    <HomeReads>
      <Page
        type="overview"
        notice={(
          <>
            {!isDemoWorkspace && (
              <CollectionPausePlainText
                access={access}
                collectionPause={overview?.collectionPause}
              />
            )}
            <HomeReadsBanner />
          </>
        )}
      >
        {!isDemoWorkspace && (
          <HomeQueue key={`queue:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
        )}
        <HomeCounts access={access} overview={overview} onAccessChange={onAccessChange} />
        {!isDemoWorkspace && reachesSection(access, "setupChecklist") && (
          <SetupChecklist key={`setup:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
        )}
        {isDemoWorkspace ? (
          overview && overview.total > 0 && <RecentChecks overview={overview} />
        ) : (
          !lacksViewCapability(access, "activity") && (
            <HomeRecentActivity key={`activity:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
          )
        )}
        {!isDemoWorkspace && reachesSection(access, "needsAttention") && (
          <OverduePolicyAcknowledgements
            key={`overdue-policies:${sessionKey}`}
            access={access}
            onAccessChange={onAccessChange}
          />
        )}
        {!isDemoWorkspace && reachesSection(access, "githubCoverage") && lacksViewCapability(access, "github") && (
          <RecordedGitHubCoverage key={`coverage:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
        )}
        {reachesSection(access, "githubSchedule") && lacksViewCapability(access, "github") && (
          <GitHubSchedule key={`schedule:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
        )}
      </Page>
    </HomeReads>
  );
}
