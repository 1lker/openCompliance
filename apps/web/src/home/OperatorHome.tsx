import { useShellPageContext } from "../ui/layout/PageContext";
import { useTranslation } from "react-i18next";
import type { ApiError, Overview, WorkspaceAccess } from "../api";
import RecordedGitHubCoverage from "../github-connection/RecordedGitHubCoverage";
import GitHubSchedule from "../GitHubSchedule";
import { CollectionPausePlainText } from "../recovery/InstallationIdentityNotice";
import { HomeFocus, Page } from "../ui/layout";
import { RecentChecks } from "../WorkspaceOverview";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import FirstRunGuide, { guidesFirstRun } from "./FirstRunGuide";
import { HomeChecks, HomeFrameworks } from "./HomeCounts";
import { HomeReads, HomeReadsBanner } from "./homeReads";
import HomeQueue from "./HomeQueue";
import HomeRecentActivity from "./HomeRecentActivity";
import HomeSummaryBand from "./HomeSummary";
import SetupChecklist from "./HomeSetupChecklist";

/**
 * Operator Home (DESIGN pattern 4). While setup is open the roadmap precedes the summary and work queue.
 * The public demo keeps its checks card and recent checks, with no band.
 */
export default function OperatorHome({
  access,
  sessionKey,
  overview,
  onAccessChange,
  onOpenSetup,
}: {
  access: WorkspaceAccess;
  sessionKey?: string;
  overview?: Overview;
  onAccessChange: (error?: ApiError) => void;
  /** Opens the first sign-in flow over Home. */
  onOpenSetup: () => void;
}) {
  const { t } = useTranslation("shell-home");
  const embedded = useShellPageContext()?.embedded;
  const isDemoWorkspace = access.workspaceId === "demo";
  const showsSetupChecklist = !isDemoWorkspace && reachesSection(access, "setupChecklist");
  return (
    <HomeReads>
      <Page
        type="dashboard"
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
        {showsSetupChecklist && (
          <SetupChecklist key={`setup:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
        )}
        <HomeFocus
          summary={!isDemoWorkspace && <HomeSummaryBand access={access} overview={overview} />}
          main={isDemoWorkspace
            ? overview && overview.total > 0 && <RecentChecks overview={overview} />
            : <HomeQueue key={`queue:${sessionKey}`} access={access} onAccessChange={onAccessChange} />}
          coverageLabel={t("home.coverage")}
          coverage={(
            <>
              {isDemoWorkspace && <HomeChecks access={access} overview={overview} />}
              <HomeFrameworks access={access} onAccessChange={onAccessChange} />
            </>
          )}
          activity={!isDemoWorkspace && !lacksViewCapability(access, "activity") && (
            <HomeRecentActivity key={`activity:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
          )}
        />
        {/* The setup checklist card names the same steps, so the "Finish setting up" row shows only without it. */}
        {!embedded && guidesFirstRun(access) && (
          <FirstRunGuide key={`first-run:${sessionKey}`} access={access} onOpen={onOpenSetup} isOfferShown={!showsSetupChecklist} />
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
