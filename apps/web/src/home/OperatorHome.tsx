import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState, type ReactNode } from "react";
import type { ApiError, Overview, WorkspaceAccess } from "../api";
import RecordedGitHubCoverage from "../github-connection/RecordedGitHubCoverage";
import GitHubSchedule from "../GitHubSchedule";
import OverdueEvidenceRequests from "../overdue-evidence/OverdueEvidenceRequests";
import { OverviewRemediationSection } from "../remediation";
import ScopedControlEvidence from "../scoped-control-evidence/ScopedControlEvidence";
import { RecentChecks } from "../WorkspaceOverview";
import HomeCounts from "./HomeCounts";
import HomeQueue from "./HomeQueue";

/**
 * The operator's Home (DESIGN pattern 4): what needs them, most urgent first, then coverage as counts
 * with their totals, then the recent record. While setup is incomplete, its checklist comes first.
 */
export default function OperatorHome({
  access,
  sessionKey,
  overview,
  onAccessChange,
  setupChecklist,
}: {
  access: WorkspaceAccess;
  sessionKey?: string;
  overview?: Overview;
  onAccessChange: (error?: ApiError) => void;
  /** The setup checklist, shown above the queue while setup is incomplete. */
  setupChecklist?: ReactNode;
}) {
  const isDemoWorkspace = access.workspaceId === "demo";
  // Each submission from the queue; sections that list the same requests read them again.
  const [submissions, setSubmissions] = useState(0);
  const submitted = useCallback(() => setSubmissions((count) => count + 1), []);
  return (
    <VStack gap={6} className="operator-overview-root">
      {setupChecklist}
      {!isDemoWorkspace && (
        <HomeQueue key={`queue:${sessionKey}`} access={access} onAccessChange={onAccessChange} onSubmitted={submitted} />
      )}
      <HomeCounts access={access} overview={overview} onAccessChange={onAccessChange} />
      {overview && overview.total > 0 && <RecentChecks overview={overview} />}
      <OverviewRemediationSection
        key={`remediation:${sessionKey}`}
        access={access}
        checks={overview?.recentChecks ?? []}
        onAccessChange={onAccessChange}
      />
      {!isDemoWorkspace && (
        <>
          <OverdueEvidenceRequests key={`overdue:${sessionKey}`} access={access} onAccessChange={onAccessChange} refreshKey={submissions} />
          <ScopedControlEvidence key={`scoped-evidence:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
          <RecordedGitHubCoverage key={`coverage:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
        </>
      )}
      <GitHubSchedule key={`schedule:${sessionKey}`} access={access} onAccessChange={onAccessChange} />
    </VStack>
  );
}
