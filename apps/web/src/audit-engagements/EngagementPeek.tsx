import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { frameworkName } from "../framework-packs/frameworkFamilies";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useState, type MouseEvent, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { readinessWords } from "../framework-packs/Readiness";
import { HandoffExportPanel } from "../handoff-package/HandoffExportPanel";
import { loadHandoffExports } from "../handoff-package/transport";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { clearToasts } from "../ui/feedback";
import { Facts, InlineFacts, ListRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { assuranceLabel, isAuditTypeStated } from "./assurance";
import { AccessWindowText, teamFacts } from "./EngagementList";
import { EngagementLifecycleState, EngagementPeriodState } from "./EngagementStates";
import {
  buildHandoffRecordTitles,
  countSelectedEvidence,
  engagementHref,
  dayBefore,
  type EngagementSectionId,
} from "./helpers";
import { getAuditEngagement } from "./transport";
import type { AuditEngagement, AuditEngagementDetail, EngagementListParams } from "./types";
import { PeekNotFound } from "../ui/states";

type PeekLoad =
  | { peekId: string; status: "loading" }
  | { peekId: string; status: "ready"; detail: AuditEngagementDetail }
  | { peekId: string; status: "missing" }
  | { peekId: string; status: "error"; message: string };

/**
 * Heavy-record side peek over the audit engagements register (DESIGN.md 1.2 & 1.3): status, at most five facts,
 * included section counts linking to the record page, `Open full record`, and `Export handoff`.
 */
export function EngagementPeek({
  access,
  peekId,
  register,
  summary,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onOpenFullRecord,
  onMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  peekId: string;
  register: EngagementListParams & { after?: string };
  summary?: AuditEngagement;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onOpenFullRecord: (section?: EngagementSectionId) => void;
  onMissing: (id: string) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const [load, setLoad] = useState<PeekLoad>(() => ({ peekId, status: "loading" }));
  const [attempt, setAttempt] = useState(0);
  const [exporting, setExporting] = useState(false);
  const [signingConfigured, setSigningConfigured] = useState(false);

  useEffect(() => {
    setExporting(false);
    setSigningConfigured(false);
    setLoad({ peekId, status: "loading" });
  }, [access.memberId, access.role, access.workspaceId, peekId]);

  const handleHandoffClose = useCallback(() => setExporting(false), []);
  const handleHandoffMissing = useCallback(() => {
    setExporting(false);
    setLoad({ peekId, status: "missing" });
    onMissing(peekId);
  }, [onMissing, peekId]);

  useEffect(() => {
    clearToasts();
  }, [peekId]);

  useEffect(() => {
    if (exporting) clearToasts();
  }, [exporting]);

  useEffect(() => {
    const controller = new AbortController();
    setLoad((current) => (current.peekId === peekId && current.status === "ready" && current.detail.engagement.id === peekId
      ? current
      : { peekId, status: "loading" }));

    void getAuditEngagement(
      peekId,
      withRequestTimeout(controller.signal),
    ).then(
      (detail) => {
        if (controller.signal.aborted) return;
        if (!sameMemberScope(detail.access, access)) {
          onAuthFailure();
          return;
        }
        setLoad({ peekId, status: "ready", detail });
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
          setLoad({ peekId, status: "missing" });
          onMissing(peekId);
          return;
        }
        setLoad({ peekId, status: "error", message: translate("couldNotLoadThisAuditEngagement") });
      },
    );

    return () => controller.abort();
  }, [access, attempt, onAuthFailure, onMissing, peekId]);

  const activeLoad: PeekLoad = load.peekId === peekId ? load : { peekId, status: "loading" };
  const detail = activeLoad.status === "ready" ? activeLoad.detail : undefined;
  const engagement = detail?.engagement ?? summary;
  const detailLoaded = Boolean(detail);
  const draft = Boolean(engagement && engagement.state === "draft" && !engagement.revokedAt);

  useEffect(() => {
    if (!detailLoaded || access.role !== "operator" || draft) {
      setSigningConfigured(false);
      return undefined;
    }
    const controller = new AbortController();
    void loadHandoffExports(peekId, withRequestTimeout(controller.signal)).then(
      (history) => {
        if (!controller.signal.aborted) setSigningConfigured(history.signingConfigured);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailure(failure);
          return;
        }
        // Leave Export handoff secondary if signing status cannot be read; HandoffExportPanel handles failures on open.
      },
    );
    return () => controller.abort();
  }, [access.memberId, access.role, access.workspaceId, detailLoaded, draft, onAuthFailure, peekId]);

  const fullRecordHref = engagementHref({ ...register, engagementId: peekId });
  function openSection(section?: EngagementSectionId) {
    return (event: MouseEvent) => {
      if (!isPlainLinkClick(event)) return;
      event.preventDefault();
      onOpenFullRecord(section);
    };
  }
  const openFullRecord = openSection();
  const title = engagement?.title ?? auditT("auditEngagement");
  const subtitle = engagement && isAuditTypeStated(engagement.assuranceType)
    ? auditT("valueAuditEngagement", { value: assuranceLabel(engagement.assuranceType) })
    : auditT("auditEngagement");

  const canReadPinned = detail
    ? access.role === "operator" || (access.role === "reviewer" && !detail.engagement.revokedAt)
    : false;
  const evidenceCount = detail ? countSelectedEvidence(detail, canReadPinned) : 0;
  const hasGovernancePinned = detail
    ? Boolean(
      (canReadPinned && detail.applicabilityStatement)
      || detail.githubWindowSample
      || (canReadPinned && detail.iso27001Soa)
      || (canReadPinned && (detail.riskSnapshots?.length ?? 0) > 0)
      || (canReadPinned && (detail.policies?.length ?? 0) > 0)
      || (canReadPinned && (detail.policyRosters?.length ?? 0) > 0)
      || (canReadPinned && (detail.risks?.length ?? 0) > 0),
    )
    : false;
  const locked = Boolean(detail?.engagement.revokedAt || detail?.engagement.state === "completed");
  const hasEvidenceSection = detail
    ? (!hasGovernancePinned || evidenceCount > 0 || (access.role === "operator" && !locked))
    : false;

  const sections: readonly { label: string; count: ReactNode; section: EngagementSectionId }[] = detail ? [
    ...(hasEvidenceSection ? [{ label: auditT("selectedEvidence"), count: inlineCount(evidenceCount), section: "evidence" as const }] : []),
    { label: auditT("auditTeam"), count: <InlineFacts items={teamFacts(detail.engagement)} />, section: "team" as const },
    ...(detail.policies?.length ? [{ label: auditT("policies"), count: inlineCount(detail.policies.length), section: "governance" as const }] : []),
    ...(detail.policyRosters?.length
      ? [{ label: auditT("policyRosters"), count: inlineCount(detail.policyRosters.length), section: "governance" as const }]
      : []),
    ...(detail.risks?.length ? [{ label: auditT("risks"), count: inlineCount(detail.risks.length), section: "governance" as const }] : []),
    ...(detail.iso27001Soa ? [{ label: auditT("iso27001SoA"), count: "1", section: "governance" as const }] : []),
    ...(detail.riskSnapshots?.length
      ? [{ label: auditT("riskSnapshots"), count: inlineCount(detail.riskSnapshots.length), section: "governance" as const }]
      : []),
    ...(detail.governanceRecords?.length
      ? [{ label: auditT("registerRecords"), count: inlineCount(detail.governanceRecords.length), section: "records" as const }]
      : []),
    ...(detail.internalAudits?.length
      ? [{ label: auditT("internalAudits"), count: inlineCount(detail.internalAudits.length), section: "records" as const }]
      : []),
    ...(detail.managementReviews?.length
      ? [{ label: auditT("managementReviews"), count: inlineCount(detail.managementReviews.length), section: "records" as const }]
      : []),
    ...(detail.nonconformities?.length
      ? [{ label: auditT("correctiveActions"), count: inlineCount(detail.nonconformities.length), section: "records" as const }]
      : []),
    ...(detail.engagement.scopeEntries?.length
      ? [{ label: auditT("programScope"), count: inlineCount(detail.engagement.scopeEntries.length), section: "governance" as const }]
      : []),
    ...(detail.applicabilityStatement ? [{ label: auditT("applicabilityStatement"), count: "1", section: "governance" as const }] : []),
    ...(detail.githubWindowSample ? [{ label: auditT("githubCollectionWindow"), count: "1", section: "governance" as const }] : []),
  ] : [];
  const reviewSummaryTotal = detail?.reviewSummary
    ? detail.reviewSummary.accepted
      + detail.reviewSummary.waitingForReview
      + detail.reviewSummary.flagged
      + detail.reviewSummary.notProvided
    : 0;

  return (
    <>
      <PeekPanel
        title={title}
        subtitle={subtitle}
        status={engagement && activeLoad.status !== "missing" ? (
          <>
            <EngagementLifecycleState engagement={engagement} />
            <EngagementPeriodState
              state={engagement.periodState}
              periodUntil={engagement.periodUntil}
              asOfOn={engagement.asOfOn ?? undefined}
            />
          </>
        ) : undefined}
        isOpen={!exporting}
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        focusKey={peekId}
        footer={activeLoad.status !== "missing" ? (
          <>
            <Button
              label={auditT("openFullRecord")}
              variant="secondary"
              href={fullRecordHref}
              onClick={openFullRecord}
            />
            <Button
              label={auditT("exportHandoff")}
              variant={access.role === "operator" && signingConfigured && !draft ? "primary" : "secondary"}
              onClick={() => setExporting(true)}
            />
          </>
        ) : undefined}
      >
        {activeLoad.status === "missing" ? (
          <PeekNotFound title={auditT("engagementUnavailable")} description={auditT("thisEngagementCouldNotBeFoundOrIsNo")} />
        ) : (
          <>
            {engagement && (
              <PeekBlock>
                <Facts placement="peek">
                  <MetadataListItem label={auditT("auditType")}>
                    {isAuditTypeStated(engagement.assuranceType)
                      ? <Text>{assuranceLabel(engagement.assuranceType)}</Text>
                      : access.role === "operator" && !engagement.revokedAt && engagement.state !== "completed"
                        ? (
                          <Link href={fullRecordHref} onClick={openFullRecord}>{auditT("setAuditType")}</Link>
                        )
                        : <Text color="secondary">{auditT("notSet")}</Text>}
                  </MetadataListItem>
                  {engagement.asOfOn ? (
                    <MetadataListItem label={auditT("asOfUTC")}>
                      <DateText value={engagement.asOfOn} />
                    </MetadataListItem>
                  ) : (
                    <MetadataListItem label={auditT("periodUTC")}>
                      <Text hasTabularNumbers>
                        <DateText value={engagement.periodFrom} /> – <DateText value={dayBefore(engagement.periodUntil)} />
                      </Text>
                    </MetadataListItem>
                  )}
                  <MetadataListItem label={auditT("access")}>
                    <Text hasTabularNumbers><AccessWindowText engagement={engagement} /></Text>
                  </MetadataListItem>
                  {access.role === "operator" && (
                    <MetadataListItem label={auditT("auditTeam")}>
                      <InlineFacts tone="body" items={teamFacts(engagement)} />
                    </MetadataListItem>
                  )}
                  {engagement.frameworkPack ? (
                    <MetadataListItem label={auditT("framework")}>
                      <TightStack>
                        <Mark kind="framework" id={engagement.frameworkPack.framework} inline>
                          <Text>{auditT("valueEditionEdition", { value: frameworkName(engagement.frameworkPack), edition: engagement.frameworkPack.edition })}</Text>
                        </Mark>
                        {detail?.frameworkReadiness && (
                          <Text type="supporting" color="secondary" hasTabularNumbers>
                            {readinessWords(detail.frameworkReadiness.figure, "short")} {auditT("asOf2")}{" "}
                            <DateText value={detail.frameworkReadiness.judgedOn} />
                          </Text>
                        )}
                      </TightStack>
                    </MetadataListItem>
                  ) : engagement.auditorFirm ? (
                    <MetadataListItem label={auditT("auditorFirm")}>
                      <Text>{engagement.auditorFirm}</Text>
                    </MetadataListItem>
                  ) : null}
                </Facts>
              </PeekBlock>
            )}

            <PeekBlock title={auditT("includedInThisEngagement")}>
              {activeLoad.status === "loading" && (
                <RegionSkeleton label={auditT("loadingEngagementSummary")} rows={3} />
              )}
              {activeLoad.status === "error" && (
                <PageFailure
                  kind="load"
                  title={activeLoad.message}
                  onRetry={() => setAttempt((value) => value + 1)}
                />
              )}
              {detail && (
                <>
                  {reviewSummaryTotal > 0 && detail.reviewSummary && (
                    <Facts
                      placement="page"
                      aria-label={auditT("reviewSummary")}
                      items={[
                        { label: auditT("accepted"), value: <Text hasTabularNumbers>{detail.reviewSummary.accepted}</Text> },
                        { label: auditT("waitingForReview"), value: <Text hasTabularNumbers>{detail.reviewSummary.waitingForReview}</Text> },
                        { label: auditT("flagged"), value: <Text hasTabularNumbers>{detail.reviewSummary.flagged}</Text> },
                        ...(detail.reviewSummary.notProvided > 0
                          ? [{ label: auditT("notProvided"), value: <Text hasTabularNumbers>{detail.reviewSummary.notProvided}</Text> }]
                          : []),
                      ]}
                    />
                  )}
                  <Rows aria-label={auditT("engagementSections")}>
                    {sections.map((section) => (
                      <ListRow
                        key={section.label}
                        title={section.label}
                        href={engagementHref({ ...register, engagementId: peekId, section: section.section })}
                        onActivate={() => onOpenFullRecord(section.section)}
                        status={typeof section.count === "string"
                          ? <Text type="supporting" color="secondary" hasTabularNumbers>{section.count}</Text>
                          : section.count}
                      />
                    ))}
                  </Rows>
                </>
              )}
            </PeekBlock>
          </>
        )}
      </PeekPanel>

      <HandoffExportPanel
        access={access}
        engagementId={peekId}
        restrictedExportClasses={engagement?.restrictedExportClasses}
        recordTitles={detail ? buildHandoffRecordTitles(detail.selections, detail.documentVersions ?? []) : undefined}
        isOpen={exporting}
        onSigningConfiguredChange={setSigningConfigured}
        onClose={handleHandoffClose}
        onMissing={handleHandoffMissing}
        onAuthFailure={onAuthFailure}
      />
    </>
  );
}
