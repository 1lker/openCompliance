import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { HandoffExportPanel } from "../handoff-package/HandoffExportPanel";
import { withRequestTimeout } from "../requestTimeout";
import { DateText } from "../ui/DateText";
import { clearToasts } from "../ui/feedback";
import { Mark } from "../ui/marks/Mark";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { assuranceLabel, isAuditTypeStated, NO_AUDIT_TYPE } from "./assurance";
import { AccessWindowText, teamSummary } from "./EngagementList";
import { EngagementLifecycleState, EngagementPeriodState } from "./EngagementStates";
import { engagementHref, isAuthError, isNotFoundError, sameAccess } from "./helpers";
import { getAuditEngagement } from "./transport";
import type { AuditEngagement, AuditEngagementDetail } from "./types";

type PeekLoad =
  | { status: "loading" }
  | { status: "ready"; detail: AuditEngagementDetail }
  | { status: "missing" }
  | { status: "error"; message: string };

/**
 * Heavy-record side peek over the audit engagements register (DESIGN.md 1.2 & 1.3): status, at most five facts,
 * included section counts linking to the record page, `Open full record`, and `Export handoff`.
 */
export function EngagementPeek({
  access,
  peekId,
  summary,
  onClose,
  onOpenFullRecord,
  onMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  peekId: string;
  summary?: AuditEngagement;
  onClose: () => void;
  onOpenFullRecord: () => void;
  onMissing: (id: string) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [load, setLoad] = useState<PeekLoad>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    setExporting(false);
    setLoad({ status: "loading" });
  }, [access.memberId, access.role, access.workspaceId, peekId]);

  useEffect(() => {
    clearToasts();
  }, [peekId]);

  useEffect(() => {
    if (exporting) clearToasts();
  }, [exporting]);

  useEffect(() => {
    const controller = new AbortController();
    setLoad((current) => (current.status === "ready" && current.detail.engagement.id === peekId ? current : { status: "loading" }));

    void getAuditEngagement(
      peekId,
      withRequestTimeout(controller.signal),
    ).then(
      (detail) => {
        if (controller.signal.aborted) return;
        if (!sameAccess(detail.access, access)) {
          onAuthFailure();
          return;
        }
        setLoad({ status: "ready", detail });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ControlScopeError) {
          onAuthFailure();
          return;
        }
        if (isAuthError(failure)) {
          onAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          setLoad({ status: "missing" });
          onMissing(peekId);
          return;
        }
        setLoad({ status: "error", message: "Could not load this audit engagement." });
      },
    );

    return () => controller.abort();
  }, [access, attempt, onAuthFailure, onMissing, peekId]);

  const detail = load.status === "ready" ? load.detail : undefined;
  const engagement = detail?.engagement ?? summary;
  const fullRecordHref = engagementHref({ engagementId: peekId });
  function openFullRecord(event: MouseEvent) {
    if (!isPlainLinkClick(event)) return;
    event.preventDefault();
    onOpenFullRecord();
  }
  const title = engagement?.title ?? "Audit engagement";
  const subtitle = engagement && isAuditTypeStated(engagement.assuranceType)
    ? `${assuranceLabel(engagement.assuranceType)} · Audit engagement`
    : "Audit engagement";

  const evidenceCount = detail
    ? detail.selections.length
      + (detail.manualEvidenceSelections?.length ?? 0)
      + (detail.prowlerEvidence?.length ?? 0)
      + (detail.documentVersions?.length ?? 0)
    : undefined;

  const sections = detail ? [
    { label: "Selected evidence", count: `${evidenceCount}` },
    { label: "Audit team", count: teamSummary(detail.engagement) },
    ...(detail.policies?.length ? [{ label: "Policies", count: `${detail.policies.length}` }] : []),
    ...(detail.risks?.length ? [{ label: "Risks", count: `${detail.risks.length}` }] : []),
    ...(detail.internalAudits?.length
      ? [{ label: "Internal audits", count: `${detail.internalAudits.length}` }]
      : []),
    ...(detail.managementReviews?.length
      ? [{ label: "Management reviews", count: `${detail.managementReviews.length}` }]
      : []),
    ...(detail.nonconformities?.length
      ? [{ label: "Corrective actions", count: `${detail.nonconformities.length}` }]
      : []),
    ...(detail.engagement.scopeEntries?.length
      ? [{ label: "Program scope", count: `${detail.engagement.scopeEntries.length}` }]
      : []),
    ...(detail.applicabilityStatement ? [{ label: "Applicability statement", count: "1" }] : []),
    ...(detail.githubWindowSample ? [{ label: "GitHub collection window", count: "1" }] : []),
  ] : [];

  return (
    <>
      <InfoDrawer
        title={title}
        subtitle={subtitle}
        isOpen={!exporting}
        onClose={onClose}
        footer={load.status !== "missing" ? (
          <>
            <Button
              label="Open full record"
              variant="secondary"
              href={fullRecordHref}
              onClick={openFullRecord}
            />
            <Button label="Export handoff" variant="primary" onClick={() => setExporting(true)} />
          </>
        ) : undefined}
      >
        <VStack gap={5}>
          {load.status === "missing" ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="Engagement unavailable"
              description="This engagement could not be found or is no longer active in your scope."
            />
          ) : (
            <>
              {engagement && (
                <>
                  <HStack gap={3} wrap="wrap" vAlign="center">
                    <EngagementLifecycleState engagement={engagement} />
                    <EngagementPeriodState
                      state={engagement.periodState}
                      periodUntil={engagement.periodUntil}
                      asOfOn={engagement.asOfOn ?? undefined}
                    />
                  </HStack>

                  <MetadataList label={{ position: "top" }}>
                    <MetadataListItem label="Audit type">
                      {isAuditTypeStated(engagement.assuranceType)
                        ? <Text>{assuranceLabel(engagement.assuranceType)}</Text>
                        : <Text color="secondary">{NO_AUDIT_TYPE}</Text>}
                    </MetadataListItem>
                    {engagement.asOfOn ? (
                      <MetadataListItem label="As of (UTC)">
                        <DateText value={engagement.asOfOn} />
                      </MetadataListItem>
                    ) : (
                      <MetadataListItem label="Period (UTC)">
                        <Text hasTabularNumbers>
                          <DateText value={engagement.periodFrom} /> – <DateText value={engagement.periodUntil} />
                        </Text>
                      </MetadataListItem>
                    )}
                    <MetadataListItem label="Access">
                      <Text hasTabularNumbers><AccessWindowText engagement={engagement} /></Text>
                    </MetadataListItem>
                    {access.role === "operator" && (
                      <MetadataListItem label="Audit team">
                        <Text hasTabularNumbers>{teamSummary(engagement)}</Text>
                      </MetadataListItem>
                    )}
                    {engagement.frameworkPack ? (
                      <MetadataListItem label="Framework">
                        <Mark kind="framework" id={engagement.frameworkPack.framework} inline>
                          <Text>{engagement.frameworkPack.name}, edition {engagement.frameworkPack.edition}</Text>
                        </Mark>
                      </MetadataListItem>
                    ) : engagement.auditorFirm ? (
                      <MetadataListItem label="Auditor firm">
                        <Text>{engagement.auditorFirm}</Text>
                      </MetadataListItem>
                    ) : null}
                  </MetadataList>
                </>
              )}

              <Divider />

              <VStack gap={3}>
                <Heading level={3} accessibilityLevel={2}>Included in this engagement</Heading>
                {load.status === "loading" && (
                  <VStack gap={2} aria-busy="true">
                    <VisuallyHidden role="status">Loading engagement summary</VisuallyHidden>
                    <Skeleton width="72%" height="var(--spacing-4)" radius={1} />
                    <Skeleton width="56%" height="var(--spacing-4)" radius={1} />
                    <Skeleton width="64%" height="var(--spacing-4)" radius={1} />
                  </VStack>
                )}
                {load.status === "error" && (
                  <Banner
                    status="error"
                    role="alert"
                    title={load.message}
                    endContent={<Button label="Retry" variant="secondary" onClick={() => setAttempt((value) => value + 1)} />}
                  />
                )}
                {detail && (
                  <>
                    {detail.selections.length > 0 && detail.reviewSummary && (
                      <Text type="supporting" color="secondary" hasTabularNumbers>
                        Accepted {detail.reviewSummary.accepted} · Waiting for review {detail.reviewSummary.waitingForReview} · Flagged {detail.reviewSummary.flagged}
                      </Text>
                    )}
                    <List hasDividers edge="flush" aria-label="Engagement sections">
                      {sections.map((section) => (
                        <ListItem
                          key={section.label}
                          label={<Link href={fullRecordHref} onClick={openFullRecord}>{section.label}</Link>}
                          endContent={<Text type="supporting" color="secondary" hasTabularNumbers>{section.count}</Text>}
                        />
                      ))}
                    </List>
                  </>
                )}
              </VStack>
            </>
          )}
        </VStack>
      </InfoDrawer>

      <HandoffExportPanel
        access={access}
        engagementId={peekId}
        isOpen={exporting}
        onClose={() => setExporting(false)}
        onMissing={() => {
          setExporting(false);
          setLoad({ status: "missing" });
          onMissing(peekId);
        }}
        onAuthFailure={onAuthFailure}
      />
    </>
  );
}
