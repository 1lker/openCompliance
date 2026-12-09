import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import EvidenceDocuments from "../../evidence-documents/EvidenceDocuments";
import { EvidenceSections } from "../../evidence-documents/EvidenceSections";
import EvidenceRegister from "../../evidence-register/EvidenceRegister";
import EvidenceWorkspace from "../../evidence/EvidenceWorkspace";
import FocusedCheckException from "../../evidence/FocusedCheckException";
import { parseExceptionTarget } from "../../evidence/exceptionRoute";
import { evidencePageSearch, parseEvidenceRoute } from "../../evidence/route";
import { Page } from "../../ui/layout";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { views } from "../../workspace-nav";
import { reachesSection } from "../../workspace-session/capabilities";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function EvidenceScreen() {
  const session = useWorkspaceRoute();
  const { access, sessionKey, search, verifyingNavigation, onNavigateSearch, onAccessChange } = session;
  // A member whose work is only what is assigned to them reads the checks their tasks name, and no documents.
  const readsDocuments = access?.role === "operator" && reachesSection(access, "evidenceDocuments");
  const documentsAvailable = readsDocuments && access.workspaceId !== "demo";
  const checksTabs = documentsAvailable ? <EvidenceSections current="checks" hasDivider={false} /> : undefined;

  if (session.evidenceDocuments && readsDocuments) {
    return (
      <EvidenceDocuments key={sessionKey} access={access} search={search}
        onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
    );
  }
  if (session.evidenceRequests && access?.role === "operator" && reachesSection(access, "evidenceRegister")) {
    return (
      <EvidenceRegister key={sessionKey} access={access} search={search}
        onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
    );
  }
  if (session.focusedException && access?.role === "operator") {
    return verifyingNavigation ? <WorkspacePending view="evidence" /> : (
      <FocusedCheckException key={`${sessionKey}:${search}`} access={access} target={parseExceptionTarget(search)}
        tabs={checksTabs} onAccessChange={onAccessChange} />
    );
  }
  if (session.unavailable) {
    return (
      <Page type="register" tabs={checksTabs}>
        <EmptyState
          title="Check unavailable"
          description="This check could not be found in the current workspace."
          headingLevel={2}
          actions={<Link href={views.evidence.href} hasUnderline>Back to checks</Link>}
        />
      </Page>
    );
  }
  const evidenceRoute = parseEvidenceRoute(search);
  if (session.selected || session.openingId !== null || evidenceRoute.result !== null || evidenceRoute.cursor !== null) {
    return (
      <EvidenceWorkspace
        checks={session.checks}
        cursor={evidenceRoute.cursor}
        nextCursor={session.nextCursor}
        result={evidenceRoute.result}
        check={session.selected}
        retentionDueAt={session.selectedRetentionDueAt}
        openingId={session.openingId ?? undefined}
        followUpId={evidenceRoute.followUpId}
        access={access}
        confirmedReview404={session.confirmedReview404}
        openDetail={session.requested !== undefined}
        restoreSelectionFocus={session.restoreSelectionFocus}
        tabs={checksTabs}
        onFocusRestored={session.clearSelectionFocus}
        onEvidenceSynced={session.syncReviewedEvidence}
        onReviewNotFound={session.handleReviewNotFound}
        onAccessChange={onAccessChange}
        onSelect={session.selectCheck}
        onResultChange={(nextResult) => onNavigateSearch(evidencePageSearch(null, nextResult))}
      />
    );
  }
  if (documentsAvailable || !session.overview) {
    return (
      <Page type="register" tabs={checksTabs}>
        <EmptyState
          title="No checks yet"
          description={access?.role === "reviewer"
            ? "Check results selected for your audit engagements appear here. An operator of this workspace shares them in an engagement."
            : "Recorded check results will appear here."}
          headingLevel={2}
        />
      </Page>
    );
  }
  return <OverviewFallback overview={session.overview} />;
}
