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
 * The operator's Home (DESIGN pattern 4): the summary band (the next audit, the late work, the failed checks, the open
 * audit requests), then from 1024 px the work that needs attention as one card, the late work first, beside a rail of
 * the program's cards (each active framework's readiness, the people figures, the setup checklist, the recent
 * record). On a phone the band comes first, then the work, then the rest. Then, at full width and only for a member
 * who does not see the setup checklist, the administrator's way into the first sign-in flow while setup is open. The parts that read on their own share one banner
 * under the page header, which names the ones that could not be read. The public demo keeps its checks card and
 * recent checks, with no band.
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
          setup={showsSetupChecklist && (
            <SetupChecklist key={`setup:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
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
