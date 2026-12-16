import { useTranslation } from "react-i18next";
import type { ApiError, Overview, WorkspaceAccess } from "../api";
import RecordedGitHubCoverage from "../github-connection/RecordedGitHubCoverage";
import GitHubSchedule from "../GitHubSchedule";
import { CollectionPausePlainText } from "../recovery/InstallationIdentityNotice";
import { HomeFocus, Page } from "../ui/layout";
import { RecentChecks } from "../WorkspaceOverview";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import FirstRunGuide, { guidesFirstRun } from "./FirstRunGuide";
import { HomeChecks, HomeFrameworks, HomeNextAudit, HomePeople } from "./HomeCounts";
import { HomeReads, HomeReadsBanner } from "./homeReads";
import HomeQueue from "./HomeQueue";
import HomeRecentActivity from "./HomeRecentActivity";
import SetupChecklist from "./HomeSetupChecklist";

/**
 * The operator's Home (DESIGN pattern 4, in focus): from 1024 px the work that needs attention, each group of it a
 * card with the late work first, beside a rail of the program's cards (the next audit, the checks, each active
 * framework's readiness, the people figures, the setup checklist). The
 * recent record follows the work. On a phone the next audit comes first, then the work, then the rest. Then, at full
 * width, the administrator's way into the first sign-in flow while a new workspace's setup is still open. The parts that read on
 * their own share one banner under the page header, which names the ones that could not be read.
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
  const isDemoWorkspace = access.workspaceId === "demo";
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
          lead={!isDemoWorkspace && overview?.nextAuditMilestone ? <HomeNextAudit access={access} overview={overview} /> : undefined}
          main={isDemoWorkspace
            ? overview && overview.total > 0 && <RecentChecks overview={overview} />
            : <HomeQueue key={`queue:${sessionKey}`} access={access} onAccessChange={onAccessChange} />}
          coverageLabel={t("home.coverage")}
          coverage={(
            <>
              <HomeChecks access={access} overview={overview} />
              <HomeFrameworks access={access} onAccessChange={onAccessChange} />
              <HomePeople access={access} />
            </>
          )}
          setup={!isDemoWorkspace && reachesSection(access, "setupChecklist") && (
            <SetupChecklist key={`setup:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
          )}
          activity={!isDemoWorkspace && !lacksViewCapability(access, "activity") && (
            <HomeRecentActivity key={`activity:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
          )}
        />
        {guidesFirstRun(access) && <FirstRunGuide key={`first-run:${sessionKey}`} access={access} onOpen={onOpenSetup} />}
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
