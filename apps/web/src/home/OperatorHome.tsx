import { useShellPageContext } from "../ui/layout/PageContext";
import { useTranslation } from "react-i18next";
import type { ApiError, Overview, WorkspaceAccess } from "../api";
import RecordedGitHubCoverage from "../github-connection/RecordedGitHubCoverage";
import GitHubSchedule from "../GitHubSchedule";
import { CollectionPausePlainText } from "../recovery/InstallationIdentityNotice";
import { HomeBoard, HomeFocus, Page } from "../ui/layout";
import { RecentChecks } from "../WorkspaceOverview";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import HomeAudit, { HomeOpening } from "./HomeAudit";
import FirstRunGuide, { guidesFirstRun, wasCutShort } from "./FirstRunGuide";
import { HomeChecks, HomeFrameworks } from "./HomeCounts";
import { HomeReads, HomeReadsBanner } from "./homeReads";
import HomeQueue from "./HomeQueue";
import HomeRecentActivity from "./HomeRecentActivity";
import HomeTests from "./HomeTests";
import SetupChecklist from "./HomeSetupChecklist";

/**
 * The operator's Home (DESIGN pattern 4), in the order of the decisions made there: one sentence of what is late and
 * when the audit's phase ends, the work behind pill tabs with its first row as the page's one primary action, the next
 * audit's phases beside it from 1024 px, then the program as quiet columns (tests, frameworks with the people figures,
 * the setup checklist) and the recent record. On a phone the same order in one column. Then, only for a member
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
  // A setup that was cut short comes first: until it is finished, the registers below hold only a part of the program.
  const cutShort = wasCutShort(access);
  // The setup checklist card names the same steps, so the "Finish setting up" row shows without it, or for a setup that was cut short.
  const guide = !embedded && guidesFirstRun(access) && (
    <FirstRunGuide key={`first-run:${sessionKey}`} access={access} onOpen={onOpenSetup} isOfferShown={!showsSetupChecklist}
      isCutShort={cutShort} />
  );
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
        {cutShort && guide}
        {isDemoWorkspace ? (
          <HomeFocus
            main={overview && overview.total > 0 && <RecentChecks overview={overview} />}
            coverageLabel={t("home.coverage")}
            coverage={(
              <>
                <HomeChecks access={access} overview={overview} />
                <HomeFrameworks access={access} onAccessChange={onAccessChange} />
              </>
            )}
          />
        ) : (
          <HomeBoard
            headline={<HomeOpening access={access} overview={overview} />}
            main={<HomeQueue key={`queue:${sessionKey}`} access={access} onAccessChange={onAccessChange} />}
            aside={<HomeAudit access={access} overview={overview} />}
            programLabel={t("home.coverage")}
            program={(
              <>
                <HomeTests access={access} />
                <HomeFrameworks access={access} onAccessChange={onAccessChange} />
              </>
            )}
            setup={showsSetupChecklist && (
              <SetupChecklist key={`setup:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
            )}
            activity={!lacksViewCapability(access, "activity") && (
              <HomeRecentActivity key={`activity:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
            )}
          />
        )}
        {!cutShort && guide}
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
