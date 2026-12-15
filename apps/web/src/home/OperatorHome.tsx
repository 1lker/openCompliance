import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { ApiError, Overview, WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import RecordedGitHubCoverage from "../github-connection/RecordedGitHubCoverage";
import GitHubSchedule from "../GitHubSchedule";
import { CollectionPausePlainText } from "../recovery/InstallationIdentityNotice";
import { DateText } from "../ui/DateText";
import { Page } from "../ui/layout";
import { RecentChecks } from "../WorkspaceOverview";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import HomeCounts from "./HomeCounts";
import { auditLabel, frameworkCount, milestoneDay } from "./homeDescription";
import { HomeReads, HomeReadsBanner, metaLine } from "./homeReads";
import HomeQueue from "./HomeQueue";
import HomeRecentActivity from "./HomeRecentActivity";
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
  // Coverage owns the request and its retry banner. Only observe its session-scoped result here.
  const packs = useQuery({ ...packsQuery(access), enabled: false });
  const active = !isDemoWorkspace && reachesSection(access, "frameworkCounts") && packs.isSuccess
    ? packs.data.filter((pack) => pack.active).length
    : undefined;
  const milestone = !isDemoWorkspace && overview?.nextAuditMilestone;
  const description = metaLine([
    active !== undefined && frameworkCount(active),
    milestone && <>{auditLabel(milestone)} <DateText value={milestoneDay(milestone)} /></>,
  ]);
  return (
    <HomeReads>
      <Page
        type="overview"
        toolbar={description && <Text color="secondary">{description}</Text>}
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
