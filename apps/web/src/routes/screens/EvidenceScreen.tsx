import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import EvidenceWorkspace from "../../evidence/EvidenceWorkspace";
import FocusedCheckException from "../../evidence/FocusedCheckException";
import { parseExceptionTarget } from "../../evidence/exceptionRoute";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { views } from "../../workspace-nav";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function EvidenceScreen() {
  const session = useWorkspaceRoute();
  const { access, sessionKey, search, verifyingNavigation, onAccessChange } = session;
  if (session.focusedException && access?.role === "operator") {
    return verifyingNavigation ? <WorkspacePending view="evidence" /> : (
      <FocusedCheckException key={`${sessionKey}:${search}`} access={access} target={parseExceptionTarget(search)}
        onAccessChange={onAccessChange} />
    );
  }
  if (session.requestedId !== null && !session.requested) {
    return (
      <EmptyState
        title="Check unavailable"
        description="This check could not be found in the current workspace."
        headingLevel={2}
        actions={<Link href={views.evidence.href} hasUnderline>Back to checks</Link>}
      />
    );
  }
  if (!session.selected) return <OverviewFallback overview={session.overview} />;
  return (
    <EvidenceWorkspace
      checks={session.checks}
      check={session.selected}
      access={access}
      confirmedReview404={session.confirmedReview404}
      openDetail={session.requested !== undefined}
      restoreSelectionFocus={session.restoreSelectionFocus}
      onFocusRestored={session.clearSelectionFocus}
      onEvidenceSynced={session.syncReviewedEvidence}
      onReviewNotFound={session.handleReviewNotFound}
      onAccessChange={onAccessChange}
      onSelect={session.selectCheck}
    />
  );
}
