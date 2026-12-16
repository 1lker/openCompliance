import type { ApiError, Overview, WorkspaceAccess } from "../api";
import RecordedGitHubCoverage from "../github-connection/RecordedGitHubCoverage";
import GitHubSchedule from "../GitHubSchedule";
import { CollectionPausePlainText } from "../recovery/InstallationIdentityNotice";
import { HomeColumns, Page } from "../ui/layout";
import { RecentChecks } from "../WorkspaceOverview";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import FirstRunGuide, { guidesFirstRun } from "./FirstRunGuide";
import HomeCounts, { HomeNextAudit } from "./HomeCounts";
import { HomeReads, HomeReadsBanner } from "./homeReads";
import HomeQueue from "./HomeQueue";
import HomeRecentActivity from "./HomeRecentActivity";
import SetupChecklist from "./SetupChecklist";

/**
 * The operator's Home (DESIGN pattern 4): from 1024 px two columns, what needs the member at the start, most urgent
 * first, with the administrator's guided first run under it while a new workspace's setup is still open, and the
 * program's facts beside it (the next audit and its phases, the checks, each active framework's readiness, the people
 * figures); on a narrower screen the next audit first, then the work, then the other facts. Then the setup checklist
 * while a step of a first audit is still to do, and the recent record. The parts that read on their own share one
 * banner under the page header, which names the ones that could not be read.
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
        <HomeColumns
          lead={!isDemoWorkspace && overview?.nextAuditMilestone ? <HomeNextAudit access={access} overview={overview} /> : undefined}
          main={isDemoWorkspace
            ? overview && overview.total > 0 && <RecentChecks overview={overview} />
            : (
              <>
                <HomeQueue key={`queue:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
                {guidesFirstRun(access) && <FirstRunGuide key={`first-run:${sessionKey}`} access={access} />}
              </>
            )}
          aside={<HomeCounts access={access} overview={overview} onAccessChange={onAccessChange} />}
          asideTitle="Coverage"
          asideHeadingId="home-counts-heading"
        />
        {!isDemoWorkspace && reachesSection(access, "setupChecklist") && (
          <SetupChecklist key={`setup:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
        )}
        {!isDemoWorkspace && !lacksViewCapability(access, "activity") && (
          <HomeRecentActivity key={`activity:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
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
