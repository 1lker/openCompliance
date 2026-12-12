import { Text } from "@astryxdesign/core/Text";
import { useCallback, useState } from "react";
import type { ApiError, Overview, WorkspaceAccess } from "../api";
import RecordedGitHubCoverage from "../github-connection/RecordedGitHubCoverage";
import GitHubSchedule from "../GitHubSchedule";
import OverdueEvidenceRequests from "../overdue-evidence/OverdueEvidenceRequests";
import { CollectionPausePlainText } from "../recovery/InstallationIdentityNotice";
import { OverviewRemediationSection } from "../remediation";
import ScopedControlEvidence from "../scoped-control-evidence/ScopedControlEvidence";
import { Page } from "../ui/layout";
import { RecentChecks } from "../WorkspaceOverview";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import HomeCounts from "./HomeCounts";
import { homeAuditMilestone } from "./homeDescription";
import { HomeReads, HomeReadsBanner } from "./homeReads";
import HomeQueue from "./HomeQueue";
import HomeRecentActivity from "./HomeRecentActivity";
import OverduePolicyAcknowledgements from "./OverduePolicyAcknowledgements";
import SetupChecklist from "./SetupChecklist";

/**
 * The operator's Home (DESIGN pattern 4): coverage as counts with their totals, so the failing checks
 * are in view first, then what needs them, most urgent first, then the setup checklist while a step of
 * a first audit is still to do, then the recent record. The parts that read on their own share one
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
  // Each submission from the queue; sections that list the same requests read them again.
  const [submissions, setSubmissions] = useState(0);
  const submitted = useCallback(() => setSubmissions((count) => count + 1), []);
  const milestoneText = homeAuditMilestone({ access, overview });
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
        {milestoneText && <Text color="secondary">{milestoneText}</Text>}
        <HomeCounts access={access} overview={overview} onAccessChange={onAccessChange} />
        {!isDemoWorkspace && (
          <HomeQueue key={`queue:${sessionKey}`} access={access} onAccessChange={onAccessChange} onSubmitted={submitted} />
        )}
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
        {!isDemoWorkspace && reachesSection(access, "remediationTasks") && (
          <OverviewRemediationSection
            key={`remediation:${sessionKey}`}
            access={access}
            checks={overview?.recentChecks ?? []}
            onAccessChange={onAccessChange}
          />
        )}
        {!isDemoWorkspace && (
          <>
            {reachesSection(access, "overdueEvidenceRequests") && (
              <OverdueEvidenceRequests
                key={`overdue:${sessionKey}`}
                access={access}
                onAccessChange={onAccessChange}
                refreshKey={submissions}
              />
            )}
            {reachesSection(access, "needsAttention") && (
              <OverduePolicyAcknowledgements
                key={`overdue-policies:${sessionKey}`}
                access={access}
                onAccessChange={onAccessChange}
              />
            )}
            {reachesSection(access, "scopedControlEvidence") && (
              <ScopedControlEvidence key={`scoped-evidence:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
            )}
            {reachesSection(access, "githubCoverage") && lacksViewCapability(access, "github") && (
              <RecordedGitHubCoverage key={`coverage:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
            )}
          </>
        )}
        {reachesSection(access, "githubSchedule") && lacksViewCapability(access, "github") && (
          <GitHubSchedule key={`schedule:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
        )}
      </Page>
    </HomeReads>
  );
}
