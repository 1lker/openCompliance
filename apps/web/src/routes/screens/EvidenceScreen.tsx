import { useState } from "react";
import { useTranslation } from "react-i18next";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import ExceptionList from "../../check-exceptions/ExceptionList";
import DocumentRecordPage from "../../evidence-documents/DocumentRecordPage";
import EvidenceDocuments from "../../evidence-documents/EvidenceDocuments";
import { EvidenceSections } from "../../evidence-documents/EvidenceSections";
import { documentRecordId } from "../../evidence-documents/route";
import EvidenceRegister from "../../evidence-register/EvidenceRegister";
import EvidenceWorkspace from "../../evidence/EvidenceWorkspace";
import FocusedCheckException from "../../evidence/FocusedCheckException";
import ReviewerSharedEvidence from "../../evidence/ReviewerSharedEvidence";
import { useSharedChecks } from "../../evidence/useSharedChecks";
import { parseExceptionTarget } from "../../evidence/exceptionRoute";
import {
  evidencePageSearch,
  hasActiveEvidenceFilters,
  pageKey,
  parseEvidenceRoute,
  SHARED_CHECK_DIGEST_PARAM,
  SHARED_CHECK_ENGAGEMENT_PARAM,
  type EvidenceFilters,
} from "../../evidence/route";
import { Page } from "../../ui/layout";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { views } from "../../workspace-nav";
import { reachesSection } from "../../workspace-session/capabilities";
import { isRoleRestricted } from "../../workspace-session/selectors";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";
import { ActionLink } from "../../ui/layout/ActionLink";

export default function EvidenceScreen() {
  const { t } = useTranslation("evidence-connectors");
  const session = useWorkspaceRoute();
  const { access, sessionKey, search, verifyingNavigation, onNavigateSearch, onAccessChange } = session;
  const evidenceRoute = parseEvidenceRoute(search);
  const filters: EvidenceFilters = {
    q: evidenceRoute.q,
    result: evidenceRoute.result,
    provider: evidenceRoute.provider,
    repository: evidenceRoute.repository,
    latest: evidenceRoute.latest,
  };
  const currentPageKey = pageKey(evidenceRoute);
  const loadedPageKey = session.state.kind === "ready" ? session.state.evidence.pageKey : undefined;
  const waitingForClearedFilters = loadedPageKey !== undefined && loadedPageKey !== currentPageKey;
  const requestedCheckId = new URLSearchParams(search).get("check")?.trim() || undefined;

  // Once a reviewer's own checks were on the screen, a search that finds none of them stays in that list.
  const [ownChecksSession, setOwnChecksSession] = useState<string | undefined>();
  if (access?.role === "reviewer" && session.checks.length > 0 && ownChecksSession !== sessionKey) setOwnChecksSession(sessionKey);
  // A filtered link reads only checks given to the reviewer directly. Checks their audits share are not among them, so
  // on arrival the shared checks are read too, instead of saying that none match.
  const arrivedByFilteredLink = access?.role === "reviewer"
    && ownChecksSession !== sessionKey
    && session.state.kind === "ready"
    && session.checks.length === 0
    && !requestedCheckId
    && !session.unavailable
    && (hasActiveEvidenceFilters(filters) || evidenceRoute.cursor !== null || waitingForClearedFilters);
  const { query: sharedChecks } = useSharedChecks(access, arrivedByFilteredLink);

  // A member whose work is only what is assigned to them reads the checks their tasks name, and no documents.
  const readsDocuments = access?.role === "operator" && reachesSection(access, "evidenceDocuments");
  const documentsAvailable = readsDocuments && access.workspaceId !== "demo";
  const checksTabs = documentsAvailable ? <EvidenceSections current="checks" /> : undefined;

  const documentId = documentRecordId(search);
  if (session.evidenceDocuments && readsDocuments && documentId !== null) {
    return <DocumentRecordPage key={`${sessionKey}:${documentId}`} access={access} documentId={documentId} onAccessChange={onAccessChange} />;
  }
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
  if (session.evidenceExceptions && access?.role === "operator" && reachesSection(access, "exceptionReadiness")) {
    return (
      <ExceptionList key={sessionKey} access={access} search={search}
        onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
    );
  }
  if (session.focusedException && access?.role === "operator") {
    return verifyingNavigation ? <WorkspacePending view="evidence" /> : (
      <FocusedCheckException key={`${sessionKey}:${search}`} access={access} target={parseExceptionTarget(search)}
        tabs={checksTabs} onAccessChange={onAccessChange} />
    );
  }
  const hasLegacyChecksView = Boolean(
    session.checks.length > 0
    || session.selected
    || session.openingId !== null
    || session.detailFailed
    || hasActiveEvidenceFilters(filters)
    || evidenceRoute.cursor !== null
    || waitingForClearedFilters,
  );
  const engagementScopedReviewer = access?.role === "reviewer"
    && session.checks.length === 0
    && !session.selected
    && !session.detailFailed
    && !hasActiveEvidenceFilters(filters)
    && evidenceRoute.cursor === null
    && !waitingForClearedFilters;

  // Engagement-scoped reviewers read checks pinned to their open audit engagements without
  // widening `/api/check-summaries` or bypassing pinned revisions and redaction boundaries.
  // Legacy check-grant reviewers already have checks in `session.checks` and keep the legacy
  // check workspace and its Check not found detail.
  if (engagementScopedReviewer) {
    return (
      <ReviewerSharedEvidence
        key={sessionKey}
        access={access}
        requestedCheckId={requestedCheckId}
        requestedEngagementId={new URLSearchParams(search).get(SHARED_CHECK_ENGAGEMENT_PARAM) ?? undefined}
        requestedDigest={new URLSearchParams(search).get(SHARED_CHECK_DIGEST_PARAM) ?? undefined}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
  }

  if (hasLegacyChecksView || session.unavailable) {
    const checksView = (
      <EvidenceWorkspace
        checks={session.checks}
        resultCounts={session.state.kind === "ready" ? session.state.evidence.resultCounts : undefined}
        cursor={evidenceRoute.cursor}
        nextCursor={session.nextCursor}
        filters={filters}
        // Only a check the URL names opens its record; the list opens checks in a peek.
        // A stale earlier check never stands in for the one the URL names.
        check={requestedCheckId && session.selected?.id === requestedCheckId ? session.selected : undefined}
        fullRecordId={requestedCheckId}
        retentionDueAt={session.selectedRetentionDueAt}
        retentionHolders={session.selectedBlockers}
        openingId={requestedCheckId ? session.openingId ?? undefined : undefined}
        detailFailed={requestedCheckId ? session.detailFailed : false}
        failedCheckId={session.failedCheckId ?? undefined}
        missingCheckId={session.unavailable ? requestedCheckId : undefined}
        onRetryDetail={session.refresh}
        followUpId={evidenceRoute.followUpId}
        peekId={requestedCheckId || !access ? null : new URLSearchParams(search).get("peek")?.trim() || null}
        // The public demo has no member to read a peek with: its rows open the full record.
        onPeekChange={access ? (checkId) => {
          const params = new URLSearchParams(search);
          if (checkId) params.set("peek", checkId);
          else params.delete("peek");
          if (!params.has("view")) params.set("view", "evidence");
          // Switching between checks replaces the entry; closing unwinds to the list it opened from.
          onNavigateSearch(`?${params}`, checkId
            ? { replace: new URLSearchParams(search).has("peek"), settled: true }
            : { unwindPeek: true, settled: true });
        } : undefined}
        access={access}
        confirmedReview404={session.confirmedReview404}
        openDetail={session.requested !== undefined}
        restoreSelectionFocus={session.restoreSelectionFocus}
        tabs={(checkFilters) => (documentsAvailable || checkFilters
          ? <EvidenceSections current="checks" showSections={documentsAvailable} end={checkFilters} />
          : undefined)}
        onFocusRestored={session.clearSelectionFocus}
        onEvidenceSynced={session.syncReviewedEvidence}
        onReviewNotFound={session.handleReviewNotFound}
        onAccessChange={onAccessChange}
        onSelect={session.selectCheck}
        onFiltersChange={(nextFilters, options) => onNavigateSearch(
          evidencePageSearch(null, nextFilters),
          { replace: options?.replace, settled: true },
        )}
      />
    );
    // An audit that could not be read is said on the shared list, so nothing shared only counts when every audit was.
    const nothingShared = sharedChecks.data?.items.length === 0 && sharedChecks.data.failedCount === 0;
    if (!arrivedByFilteredLink || nothingShared) return checksView;
    if (sharedChecks.isPending) return <WorkspacePending view="evidence" />;
    return (
      <ReviewerSharedEvidence
        key={sessionKey}
        access={access}
        requestedResult={evidenceRoute.result}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
  }
  if (documentsAvailable || !session.overview) {
    return (
      <Page type="register" tabs={checksTabs}>
        <EmptyState
          title={t("evidence.noChecksYet")}
          description={access?.role === "reviewer"
            ? t("evidence.checkResultsSelectedForYourAuditEngagements")
            : t("evidence.checksComeFromAConnectedSourceSuch")}
          headingLevel={2}
          actions={access && !isRoleRestricted(access, "connectors")
            ? <ActionLink href={views.connectors.href} label={t("evidence.setUpAConnector")} />
            : undefined}
        />
      </Page>
    );
  }
  return <OverviewFallback overview={session.overview} />;
}
