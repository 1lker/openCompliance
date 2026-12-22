import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { CommentCount } from "../comments/CommentCount";
import { RecordStatusSelect } from "../ui/status/RecordStatusSelect";
import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { useLayoutEffect, useRef, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import RecordComments from "../comments/RecordComments";
import { iso27001Href } from "../iso27001-isms/route";
import { MemberPerson } from "../people/useMemberPeople";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useRecordTitle } from "../ui/documentTitle";
import {
  Facts,
  InlineFacts,
  Page,
  PageFailure,
  Region,
  RequirementCode,
  useTabPanelIds,
} from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import RiskAcceptanceSection from "./RiskAcceptanceSection";
import RiskDetails from "./RiskDetails";
import RiskExceptions from "./RiskExceptions";
import RiskHistory from "./RiskHistory";
import { RiskOutcome } from "./RiskOutcome";
import { RiskRatingFact } from "./RiskRatingFact";
import RiskVendorFindings from "./RiskVendorFindings";
import { riskListHref, type RiskList, type RiskTab } from "./route";
import { RiskStatusCell, RiskTreatmentCell } from "./riskStatus";
import TreatmentControls from "./TreatmentControls";
import TreatmentItemsSection from "./TreatmentItemsSection";
import type { Risk } from "./transport";
import type { AcceptanceHost } from "./useRiskAcceptance";
import { RecordNotFound } from "../ui/states";

/**
 * Full record page for a risk (DESIGN.md pattern 1, "Register list and record detail"): what the assessment came to and
 * what still waits lead the Overview tab, then the plan, the controls and the findings behind it. The owner, the two
 * ratings and the treatment stand beside every tab.
 */
export type RiskRecordRefreshFailure = {
  loadedAt?: number;
  onRetry: () => void;
  isRetrying?: boolean;
};

export default function RiskRecordPage({
  access,
  risk,
  status,
  refreshFailure,
  tab,
  searchQuery,
  list,
  formOpen,
  loading,
  staleTreatmentPins,
  acceptanceHost,
  overlays,
  onTab,
  onRetry,
  onReassess,
  onCloseRisk,
  onReopenRisk,
  onPeekControl,
  onAccessError,
  onStaleTreatmentPin,
  onReloadRisk,
}: {
  access: WorkspaceAccess;
  risk: Risk | undefined;
  status: "loading" | "ready" | "missing" | "error";
  refreshFailure?: RiskRecordRefreshFailure;
  tab: RiskTab;
  searchQuery?: string;
  /** The register list the record was opened from, which its breadcrumb returns to; a closed risk returns to Closed. */
  list?: RiskList;
  formOpen: boolean;
  loading: boolean;
  staleTreatmentPins: ReadonlySet<string>;
  acceptanceHost: AcceptanceHost;
  overlays?: ReactNode;
  onTab: (tab: RiskTab) => void;
  onRetry: () => void;
  onReassess: (risk: Risk, buttonId: string) => void;
  onCloseRisk?: (risk: Risk) => void;
  onReopenRisk?: (risk: Risk) => void;
  onPeekControl?: (controlId: string, revision?: number) => void;
  onAccessError: (failure: unknown) => void;
  onStaleTreatmentPin: (pin: string) => void;
  onReloadRisk: (risk: Risk, signal: AbortSignal) => Promise<unknown>;
}) {
  const { t } = useTranslation("policies-risks-checks");
  useOwnPageHeader(true);
  useRecordTitle(risk?.title);
  const heading = useRef<HTMLHeadingElement>(null);
  const { tabId, panelId } = useTabPanelIds<RiskTab>();
  const loadedId = risk?.id;

  useLayoutEffect(() => {
    if (loadedId) heading.current?.focus();
  }, [loadedId]);

  const listHref = riskListHref(searchQuery, risk?.closure ? "closed" : list);
  const crumbs = (current: string) => (
    <Breadcrumbs label={t("risks.navigation")}>
      <BreadcrumbItem href={listHref}>{t("risks.risks")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (status === "missing") {
    return (
      <Page type="record" title={t("risks.risk")} breadcrumbs={crumbs(t("risks.notFound"))} overlays={overlays}>
        <RecordNotFound title={t("risks.missing")} back={{ href: listHref, label: t("risks.back") }} />
      </Page>
    );
  }

  if (!risk) {
    if (status === "error") {
      return (
        <Page type="record" title={t("risks.risk")} breadcrumbs={crumbs(t("risks.loadError"))} overlays={overlays}>
          <PageFailure
            kind="load"
            title={t("risks.loadFailed")}
            onRetry={onRetry}
          />
        </Page>
      );
    }
    return (
      <PageSkeleton kind="record" label={t("risks.loadingRisk")} hasOutcome hasTabs breadcrumbs={crumbs(t("risks.loading"))} overlays={overlays} />
    );
  }

  const canManage = reachesSection(access, "manageRisks");
  const isClosed = Boolean(risk.closure);
  const canReadHistory = reachesSection(access, "riskHistory");
  const canOpenSoa = !lacksViewCapability(access, "iso27001-isms");
  // A section with nothing to show has no tab: Exceptions until a check exception names this risk,
  // Acceptance until the treatment is Accept.
  const hasExceptionsTab = risk.exceptions.length > 0;
  const hasAcceptanceTab = risk.treatment?.strategy === "accept";
  const activeTab: RiskTab = (tab === "history" && !canReadHistory)
    || (tab === "exceptions" && !hasExceptionsTab)
    || (tab === "acceptance" && !hasAcceptanceTab)
    ? "controls"
    : tab;
  const reassessId = `reassess-risk-${risk.id}`;
  const reopenId = `reopen-risk-${risk.id}`;
  const treatmentPin = `${risk.id}:${risk.revision}`;

  const tabs = (
    <TabList role="tablist" value={activeTab} onChange={(value) => onTab(value as RiskTab)} aria-label={t("risks.sections")}>
      <Tab id={tabId("controls")} panelId={panelId("controls")} value="controls" label={t("risks.overview")} />
      {hasExceptionsTab && (
        <Tab
          id={tabId("exceptions")}
          panelId={panelId("exceptions")}
          value="exceptions"
          label={t("risks.exceptions")}
          endContent={<TabCount value={risk.exceptions.length} />}
        />
      )}
      {hasAcceptanceTab && (
        <Tab id={tabId("acceptance")} panelId={panelId("acceptance")} value="acceptance" label={t("risks.acceptance")} />
      )}
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label={t("risks.details")} />
      {canReadHistory && (
        <Tab
          id={tabId("history")}
          panelId={panelId("history")}
          value="history"
          label={t("risks.history")}
        />
      )}
      <Tab id={tabId("comments")} panelId={panelId("comments")} value="comments" label={t("risks.comments")} endContent={<CommentCount access={access} kind="risk" recordId={risk.id} />} />
    </TabList>
  );

  const annexACodes = risk.annexACodes ?? [];

  const transition = isClosed ? onReopenRisk : onCloseRisk;
  const canTransition = canManage && Boolean(transition);
  const facts = (
    <Facts placement="page">
      <MetadataListItem label={t("risks.owner")}>
        <MemberPerson person={risk.owner} operator={risk.ownerActive} />
      </MetadataListItem>
      <MetadataListItem label={t("risks.inherentRating")}>
        <RiskRatingFact risk={risk} assessment="inherent" />
      </MetadataListItem>
      <MetadataListItem label={t("risks.residualRating")}>
        <RiskRatingFact risk={risk} assessment="residual" />
      </MetadataListItem>
      <MetadataListItem label={t("risks.treatment")}>
        <RiskTreatmentCell risk={risk} />
      </MetadataListItem>
      {canTransition && risk.treatment?.strategy === "accept" && !isClosed && !risk.draft && (
        <MetadataListItem label={t("risks.acceptance")}>
          <RiskStatusCell risk={risk} />
        </MetadataListItem>
      )}
    </Facts>
  );

  const primaryAction = canManage ? (
    isClosed ? (
      onReopenRisk ? (
        <Button
          id={reopenId}
          label={t("risks.reopenRisk")}
          variant="primary"
          isDisabled={formOpen || loading}
          onClick={() => onReopenRisk(risk)}
        />
      ) : undefined
    ) : (
      <Button
        id={reassessId}
        label={t("risks.reassess")}
        variant="primary"
        isDisabled={formOpen || loading}
        onClick={() => onReassess(risk, reassessId)}
      />
    )
  ) : undefined;

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(risk.title)}
      title={risk.title}
      summary={activeTab === "controls" ? undefined : risk.riskStatement}
      headingRef={heading}
      status={!canTransition && <RiskStatusCell risk={risk} />}
      primaryAction={(
        <>
          {canManage && transition && (
            <RecordStatusSelect
              label={t("risks.riskStatus")}
              value={isClosed ? t("risks.closed") : risk.draft ? t("risks.draft") : t("risks.active")}
              isDisabled={formOpen || loading}
              transitions={[{
                label: isClosed ? t("risks.reopenRisk") : t("risks.closeRisk"),
                variant: isClosed ? undefined : "destructive",
                onClick: () => transition(risk),
              }]}
            />
          )}
          {primaryAction}
        </>
      )}
      tabs={tabs}
      tabPanel={{ id: panelId(activeTab), labelledBy: tabId(activeTab) }}
      notice={refreshFailure ? (
        <PageFailure
          kind="refresh"
          title={t("risks.refreshFailed")}
          description={refreshFailure.loadedAt ? undefined : t("risks.lastLoaded")}
          loadedAt={refreshFailure.loadedAt}
          isRetrying={refreshFailure.isRetrying}
          onRetry={refreshFailure.onRetry}
        />
      ) : undefined}
      facts={facts}
      plainFacts
      leadFacts={[t("risks.owner"), t("risks.treatment")]}
      overlays={overlays}
    >
      {activeTab === "controls" && (
        <>
          <RiskOutcome risk={risk} />
          <Region title={t("risks.statement")}>
            <WrittenText as="p">{risk.riskStatement}</WrittenText>
          </Region>
          <TreatmentItemsSection
            key={`items:${risk.id}`}
            access={access}
            risk={risk}
            onAccessError={onAccessError}
            onPeekControl={onPeekControl}
          />
          <TreatmentControls
            key={treatmentPin}
            access={access}
            risk={risk}
            needsReload={staleTreatmentPins.has(treatmentPin)}
            onAccessError={onAccessError}
            onStaleRisk={() => onStaleTreatmentPin(treatmentPin)}
            onReloadRisk={(signal) => onReloadRisk(risk, signal)}
            onPeekControl={onPeekControl}
          />
          {reachesSection(access, "riskVendorFindings") && <RiskVendorFindings access={access} riskId={risk.id} />}
          {annexACodes.length > 0 && (
            <Region
              title={t("risks.annexReferences")}
              mark={{ kind: "framework", id: "iso-iec-27001" }}
              meta={formatInlineCount(annexACodes.length)}
              actions={canOpenSoa ? (
                <Link href={iso27001Href({ section: "soa" })}>
                  {t("risks.openSoa")}
                </Link>
              ) : undefined}
            >
              <InlineFacts
                tone="body"
                items={annexACodes.map((code) => <RequirementCode key={code}>{code}</RequirementCode>)}
              />
            </Region>
          )}
        </>
      )}
      {activeTab === "exceptions" && <RiskExceptions access={access} exceptions={risk.exceptions} />}
      {activeTab === "acceptance" && (
        <RiskAcceptanceSection access={access} risk={risk} host={acceptanceHost} disabled={formOpen || loading} />
      )}
      {activeTab === "details" && <RiskDetails access={access} risk={risk} />}
      {activeTab === "history" && canReadHistory && (
        <RiskHistory key={`${risk.id}:${risk.revision}`} current={risk} access={access} onAccessError={onAccessError} />
      )}
      {activeTab === "comments" && (
        <RecordComments key={`comments:${risk.id}`} access={access} kind="risk" recordId={risk.id} onAccessError={onAccessError} />
      )}
    </Page>
  );
}
