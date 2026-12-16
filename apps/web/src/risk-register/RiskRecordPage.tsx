import { CommentCount } from "../comments/CommentCount";
import { RecordStatusSelect } from "../ui/status/RecordStatusSelect";
import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import RecordComments from "../comments/RecordComments";
import { iso27001Href } from "../iso27001-isms/route";
import { MemberPerson } from "../people/useMemberPeople";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useRecordTitle } from "../ui/documentTitle";
import {
  ContentStack,
  Facts,
  InlineFacts,
  Page,
  PageFailure,
  Region,
  RequirementCode,
  useTabPanelIds,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import RiskAcceptanceSection from "./RiskAcceptanceSection";
import RiskDetails from "./RiskDetails";
import RiskExceptions from "./RiskExceptions";
import RiskHistory from "./RiskHistory";
import { riskListHref, type RiskList, type RiskTab } from "./route";
import { formatRatingPair, RiskStatusCell, RiskTreatmentCell } from "./riskStatus";
import TreatmentControls from "./TreatmentControls";
import TreatmentItemsSection from "./TreatmentItemsSection";
import type { Risk } from "./transport";
import type { AcceptanceHost } from "./useRiskAcceptance";
import { RecordNotFound } from "../ui/states";

/**
 * Full record page for a risk (DESIGN.md pattern 1; Astryx detail-page / table-page frame):
 * Capped 960 column → Breadcrumbs + PageHeader → frameless multi-column Facts of 5 facts →
 * TabList (Treatment controls, Exceptions, Acceptance, Details, History, Comments) → active tab section.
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
  useOwnPageHeader(true);
  useRecordTitle(risk?.title);
  const host = usePageHostContext();
  const heading = useRef<HTMLHeadingElement>(null);
  const { tabId, panelId } = useTabPanelIds<RiskTab>();
  const loadedId = risk?.id;

  useLayoutEffect(() => {
    if (loadedId) heading.current?.focus();
  }, [loadedId]);

  const listHref = riskListHref(searchQuery, risk?.closure ? "closed" : list);
  const crumbs = (current: string) => (
    <Breadcrumbs label="Risk navigation">
      <BreadcrumbItem href={listHref}>Risks</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (status === "missing") {
    return (
      <Page type="record" title="Risk" breadcrumbs={crumbs("Not found")} overlays={overlays}>
        <RecordNotFound title="Risk not found" back={{ href: listHref, label: "Back to risks" }} />
      </Page>
    );
  }

  if (!risk) {
    if (status === "error") {
      return (
        <Page type="record" title="Risk" breadcrumbs={crumbs("Load error")} overlays={overlays}>
          <PageFailure
            kind="load"
            title="Could not load this risk."
            onRetry={onRetry}
          />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={crumbs("Loading")}
          />
          <PageSkeleton kind="record" label="Loading risk" />
        </ContentStack>
      </Page>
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
    <TabList role="tablist" value={activeTab} onChange={(value) => onTab(value as RiskTab)} aria-label="Risk sections">
      <Tab id={tabId("controls")} panelId={panelId("controls")} value="controls" label="Treatment controls" endContent={<TabCount value={risk.treatmentControlCount} />} />
      {hasExceptionsTab && (
        <Tab
          id={tabId("exceptions")}
          panelId={panelId("exceptions")}
          value="exceptions"
          label="Exceptions"
          endContent={<TabCount value={risk.exceptions.length} />}
        />
      )}
      {hasAcceptanceTab && (
        <Tab id={tabId("acceptance")} panelId={panelId("acceptance")} value="acceptance" label="Acceptance" />
      )}
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label="Details" />
      {canReadHistory && (
        <Tab
          id={tabId("history")}
          panelId={panelId("history")}
          value="history"
          label="History"
        />
      )}
      <Tab id={tabId("comments")} panelId={panelId("comments")} value="comments" label="Comments" endContent={<CommentCount access={access} kind="risk" recordId={risk.id} />} />
    </TabList>
  );

  const inherentRating = formatRatingPair(risk);
  const residualRating = formatRatingPair(risk, "residual");
  const annexACodes = risk.annexACodes ?? [];

  const transition = isClosed ? onReopenRisk : onCloseRisk;
  const canTransition = canManage && Boolean(transition);
  const facts = (
    <Facts placement="page">
      <MetadataListItem label="Owner">
        <MemberPerson person={risk.owner} operator={risk.ownerActive} />
      </MetadataListItem>
      <MetadataListItem label="Inherent rating">
        <Text color={inherentRating ? "primary" : "secondary"}>
          {inherentRating ?? "Not assessed"}
        </Text>
      </MetadataListItem>
      <MetadataListItem label="Residual rating">
        <Text color={residualRating ? "primary" : "secondary"}>
          {residualRating ?? "Not assessed"}
        </Text>
      </MetadataListItem>
      <MetadataListItem label="Treatment">
        <RiskTreatmentCell risk={risk} />
      </MetadataListItem>
      {canTransition && risk.treatment?.strategy === "accept" && !isClosed && !risk.draft && (
        <MetadataListItem label="Acceptance">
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
          label="Reopen risk"
          variant="primary"
          isDisabled={formOpen || loading}
          onClick={() => onReopenRisk(risk)}
        />
      ) : undefined
    ) : (
      <Button
        id={reassessId}
        label="Reassess risk"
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
      summary={risk.riskStatement}
      headingRef={heading}
      status={!canTransition && <RiskStatusCell risk={risk} />}
      primaryAction={(
        <>
          {canManage && transition && (
            <RecordStatusSelect
              label="Risk status"
              value={isClosed ? "Closed" : risk.draft ? "Draft" : "Active"}
              isDisabled={formOpen || loading}
              transitions={[{
                label: isClosed ? "Reopen risk" : "Close risk",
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
          title="Could not refresh this risk."
          description={refreshFailure.loadedAt ? undefined : "Showing the last loaded record."}
          loadedAt={refreshFailure.loadedAt}
          isRetrying={refreshFailure.isRetrying}
          onRetry={refreshFailure.onRetry}
        />
      ) : undefined}
      facts={facts}
      overlays={overlays}
    >
      {activeTab === "controls" && (
        <>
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
          <TreatmentItemsSection
            key={`items:${risk.id}`}
            access={access}
            risk={risk}
            onAccessError={onAccessError}
            onPeekControl={onPeekControl}
          />
          {annexACodes.length > 0 && (
            <Region
              title="ISO 27001 Annex A references"
              mark={{ kind: "framework", id: "iso-iec-27001" }}
              meta={String(annexACodes.length)}
              actions={canOpenSoa ? (
                <Link href={iso27001Href({ section: "soa" })}>
                  Open Statement of Applicability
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
