import { Icon } from "@astryxdesign/core/Icon";
import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { useEvidenceExport } from "../evidence-archive/useEvidenceExport";
import { packListName } from "../framework-packs/frameworkFamilies";
import type { PackSummary } from "../framework-packs/transport";
import { ApiError, apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { useIsNarrow } from "../ui/breakpoints";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { Page, PageFailure, PageHeaderMenu, TabPanel } from "../ui/layout";
import { TabCount } from "../ui/layout/TabCount";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import ClausesSection from "./ClausesSection";
import GapsSection from "./GapsSection";
import OverviewSection from "./OverviewSection";
import {
  invalidateSoaQueries,
  iso27001IsmsKeys,
  iso27001ReadinessQuery,
  upsertSoaHeaderInCache,
} from "./queries";
import RisksSection from "./RisksSection";
import {
  buildIso27001Search,
  parseIso27001Route,
  type Iso27001NavigateOptions,
  type Iso27001Route,
  type Iso27001Section,
} from "./route";
import SoaSection from "./SoaSection";
import TraceabilitySection from "./TraceabilitySection";
import { seedIso27001SoaFromAdopted } from "./transport";

const SECTION_TITLES: Record<Iso27001Section, string> = {
  get overview() { return translate("overview"); },
  get soa() { return translate("statementOfApplicability"); },
  get risks() { return translate("riskAssessment"); },
  get clauses() { return translate("clauses410"); },
  get traceability() { return translate("traceability"); },
  get gaps() { return translate("gaps"); },
};

/**
 * ISO/IEC 27001:2022 ISMS readiness workspace.
 * Hosted inside Frameworks' ISO/IEC 27001 inner sidebar (`embeddedInFramework`), or standalone
 * with its own `TabList`/`TabPanel` sections (`?section=overview|soa|risks|clauses|traceability|gaps`).
 */
export default function Iso27001IsmsWorkspace({
  access,
  search,
  pack,
  onNavigateSearch,
  onAccessChange,
  embeddedInFramework = false,
  notice,
}: {
  access: WorkspaceAccess;
  search: string;
  /** The framework as its page names it, for the evidence export. */
  pack: PackSummary;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
  embeddedInFramework?: boolean;
  /** What the framework's page has to say above the section, while no refresh has failed. */
  notice?: ReactNode;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const queryClient = useQueryClient();
  const narrow = useIsNarrow();
  const evidenceExport = useEvidenceExport(access, { kind: "framework", pack, name: packListName(pack) });
  const toast = useActionToast();
  const route = useMemo(() => parseIso27001Route(search), [search]);
  useRecordTitle(embeddedInFramework ? t("isoIEC27001", { value: SECTION_TITLES[route.section] }) : undefined);

  const canManageSoa = reachesSection(access, "manageIso27001Soa");
  const canApproveSoa = reachesSection(access, "approveIso27001Soa");
  const canManageRisk = reachesSection(access, "manageRiskAssessment");
  const canManageObjectives = reachesSection(access, "manageIsmsObjectives");

  const [seedingSoa, setSeedingSoa] = useState(false);
  const [newDraftRequested, setNewDraftRequested] = useState(false);
  const [approveSoaRequested, setApproveSoaRequested] = useState(false);
  const [freezeSnapshotRequested, setFreezeSnapshotRequested] = useState(false);
  const [documentMethodRequested, setDocumentMethodRequested] = useState(false);
  const seedControllerRef = useRef<AbortController | null>(null);
  const seedRequestIdRef = useRef<string | null>(null);
  const seedSectionRef = useRef<Iso27001Section | null>(null);
  const sectionRef = useRef(route.section);
  sectionRef.current = route.section;
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  const abortSeed = useCallback(() => {
    if (seedControllerRef.current) {
      seedControllerRef.current.abort();
      seedControllerRef.current = null;
    }
    seedSectionRef.current = null;
    setSeedingSoa(false);
  }, []);

  useEffect(() => {
    seedRequestIdRef.current = null;
    setSeedingSoa(false);
    return () => {
      seedControllerRef.current?.abort();
      seedControllerRef.current = null;
    };
  }, [scopeKey]);

  // A seed that was started on one section stops when the person leaves that section.
  useEffect(() => {
    if (seedSectionRef.current !== null && route.section !== seedSectionRef.current) {
      abortSeed();
    }
  }, [route.section, abortSeed]);

  const navigate = useCallback(
    (next: Partial<Iso27001Route>, options?: Iso27001NavigateOptions) => {
      const merged: Iso27001Route = { ...route, ...next };
      const section = merged.section;
      if (seedSectionRef.current !== null && section !== seedSectionRef.current) {
        abortSeed();
      }
      const cleaned: Iso27001Route = {
        section,
        version: section === "soa" ? merged.version : null,
        domain: section === "soa" ? merged.domain : null,
        entry: section === "soa" ? merged.entry : null,
        snapshot: section === "risks" ? merged.snapshot : null,
        risk: section === "traceability" ? merged.risk : null,
        gapKind: section === "gaps" ? merged.gapKind : null,
        page: section === "clauses" ? merged.page : 0,
        peek: section === "clauses" ? merged.peek : null,
        historyPage: section === "clauses" && merged.peek ? merged.historyPage : 0,
        register: section === "clauses" ? merged.register : null,
        q: section === route.section || next.q !== undefined ? merged.q : null,
        state: section === route.section || next.state !== undefined ? merged.state : null,
        engagementId: merged.engagementId,
      };
      const navOptions: NavigateSearchOptions = typeof options === "boolean"
        ? { replace: options, settled: true }
        : { ...options, settled: true };
      onNavigateSearch(buildIso27001Search(cleaned), navOptions);
    },
    [abortSeed, onNavigateSearch, route],
  );

  const clearExternalRequests = useCallback(() => {
    setNewDraftRequested(false);
    setApproveSoaRequested(false);
    setFreezeSnapshotRequested(false);
    setDocumentMethodRequested(false);
  }, []);

  const readinessQuery = useQuery(iso27001ReadinessQuery(access, route.engagementId));

  const data = readinessQuery.data;

  const handleSeedSoa = useCallback(async () => {
    if (seedingSoa) return;
    seedControllerRef.current?.abort();
    const controller = new AbortController();
    const startedOn = sectionRef.current;
    seedSectionRef.current = startedOn;
    seedControllerRef.current = controller;
    const requestId = seedRequestIdRef.current ?? (seedRequestIdRef.current = createRequestId("soa-seed"));
    setSeedingSoa(true);
    try {
      const created = await seedIso27001SoaFromAdopted(
        access,
        null,
        requestId,
        controller.signal,
      );
      if (controller.signal.aborted || sectionRef.current !== startedOn) return;
      seedRequestIdRef.current = null;
      queryClient.setQueryData(iso27001IsmsKeys.soaDetail(access, created.version.id), created);
      upsertSoaHeaderInCache(queryClient, access, created.version);
      invalidateSoaQueries(queryClient, access, created.version.id);
      if (seedControllerRef.current === controller) {
        seedControllerRef.current = null;
        seedSectionRef.current = null;
        setSeedingSoa(false);
      }
      navigate({ section: "soa", version: created.version.id, entry: null }, startedOn === "soa");
      toast.done(t("draftVSeededFromAdoptedISOControls", { versionNumber: formatCount(created.version.versionNumber) }));
    } catch (failure: unknown) {
      if (controller.signal.aborted || sectionRef.current !== startedOn) return;
      if (isAuthError(failure)) {
        seedRequestIdRef.current = null;
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      const status = failure instanceof ApiError ? failure.status : undefined;
      if (
        code === "iso27001_no_adopted_controls"
        || code === "iso27001_soa_draft_already_exists"
        || code === "request_id_reused"
        || status === 400
        || status === 403
      ) {
        seedRequestIdRef.current = null;
      }
      if (code === "iso27001_no_adopted_controls") {
        toast.failed(t("adoptISO27001StarterControlsBeforeSeeding"));
      } else if (code === "iso27001_soa_draft_already_exists") {
        toast.failed(t("anActiveStatementOfApplicabilityDraftAlready"));
        invalidateSoaQueries(queryClient, access);
        if (seedControllerRef.current === controller) {
          seedControllerRef.current = null;
          seedSectionRef.current = null;
          setSeedingSoa(false);
        }
        navigate({ section: "soa" });
      } else {
        toast.failed(t("couldNotSeedTheStatementOfApplicability"));
      }
    } finally {
      if (seedControllerRef.current === controller) {
        seedControllerRef.current = null;
        seedSectionRef.current = null;
        setSeedingSoa(false);
      }
    }
  }, [access, navigate, onAccessChange, queryClient, seedingSoa, toast]);

  const primaryAction = useMemo(() => {
    if (!data) return undefined;
    switch (route.section) {
      case "overview":
        if (!data.packActivated) {
          return undefined;
        }
        if (canManageSoa && data.soaSummary.canSeedFromAdopted && !data.soaSummary.activeDraft && !data.soaSummary.latestApproved) {
          return (
            <Button
              label={t("startFirstSoAFromAdoptedISOControls")}
              variant="primary"
              data-long-label="true"
              isLoading={seedingSoa}
              onClick={() => void handleSeedSoa()}
            />
          );
        }
        if (data.soaSummary.activeDraft) {
          const draft = data.soaSummary.activeDraft;
          return (
            <Button
              label={t("continueSoADraft")}
              variant="primary"
              onClick={() => navigate({ section: "soa", version: draft.id, entry: null })}
            />
          );
        }
        if (!data.soaSummary.latestApproved && canManageSoa) {
          return (
            <Button
              label={t("startStatementOfApplicability")}
              variant="primary"
              data-long-label="true"
              onClick={() => navigate({ section: "soa" })}
            />
          );
        }
        if (data.gaps.length > 0) {
          return (
            <Button
              label={t("reviewOpenGaps")}
              variant="primary"
              onClick={() => navigate({ section: "gaps" })}
            />
          );
        }
        return undefined;
      case "soa":
        if (data.soaSummary.activeDraft && canApproveSoa) {
          const draft = data.soaSummary.activeDraft;
          const viewingOtherVersion = route.version !== null && route.version !== draft.id;
          return (
            <Button
              label={viewingOtherVersion ? t("approveDraftV", { versionNumber: formatCount(draft.versionNumber) }) : t("approveVersion")}
              variant="primary"
              onClick={(event) => {
                event.currentTarget.focus();
                setApproveSoaRequested(true);
              }}
            />
          );
        }
        // With no version at all, the first draft starts from the controls the workspace already adopted when it can;
        // a blank draft is the quieter way in.
        if (!data.soaSummary.activeDraft && canManageSoa && data.soaSummary.canSeedFromAdopted && !data.soaSummary.latestApproved) {
          return (
            <Button
              label={t("startFirstSoAFromAdoptedISOControls")}
              variant="primary"
              data-long-label="true"
              isLoading={seedingSoa}
              onClick={() => void handleSeedSoa()}
            />
          );
        }
        if (!data.soaSummary.activeDraft && canManageSoa) {
          return (
            <Button
              data-create-action="true"
              label={t("newDraft")}
              icon={<Icon icon="oc:add" />}
              variant="primary"
              onClick={(event) => {
                event.currentTarget.focus();
                setNewDraftRequested(true);
              }}
            />
          );
        }
        return undefined;
      case "risks":
        if (!canManageRisk) return undefined;
        // A snapshot freezes the documented method, so the method comes first.
        return data.riskSummary.methodDocumented ? (
          <Button
            label={t("freezeSnapshot")}
            variant="primary"
            onClick={(event) => {
              event.currentTarget.focus();
              setFreezeSnapshotRequested(true);
            }}
          />
        ) : (
          <Button
            label={t("documentMethod")}
            variant="primary"
            onClick={(event) => {
              event.currentTarget.focus();
              setDocumentMethodRequested(true);
            }}
          />
        );
      case "clauses":
      case "traceability":
      case "gaps":
        return undefined;
    }
  }, [data, route.section, route.version, canManageSoa, canApproveSoa, canManageRisk, seedingSoa, handleSeedSoa, navigate, t]);

  // While no method is documented the page's one primary is Document method, and freezing a snapshot (which the server
  // allows without one) waits in the header's "..." for the same members.
  const riskMenu = data && route.section === "risks" && canManageRisk && !data.riskSummary.methodDocumented ? (
    <PageHeaderMenu
      label={t("moreRiskAssessmentActions")}
      items={[{ label: t("freezeSnapshot"), onClick: () => setFreezeSnapshotRequested(true) }]}
    />
  ) : undefined;

  // A phone has no room for a second button beside this page's long primary labels.
  const secondaryActions = <>{narrow ? evidenceExport.menu : evidenceExport.button}{riskMenu}</>;

  const hasSoa = Boolean(data?.soaSummary.latestApproved || data?.soaSummary.activeDraft);
  const showStandaloneGapsCount = Boolean(data && (hasSoa || data.gaps.length > 0));

  const tabs = embeddedInFramework ? undefined : (
    <TabList
      value={route.section}
      onChange={(value) => {
        navigate({ section: value as Iso27001Section }, true);
      }}
      aria-label={t("iso27001ISMSSections")}
    >
      <Tab value="overview" label={t("overview")} />
      <Tab value="soa" label={t("statementOfApplicability")} />
      <Tab value="risks" label={t("riskAssessment")} />
      <Tab value="clauses" label={t("clauses410")} />
      <Tab value="traceability" label={t("traceability")} />
      <Tab value="gaps" label={t("gaps")} endContent={showStandaloneGapsCount && data ? <TabCount value={data.gaps.length} /> : undefined} />
    </TabList>
  );

  const isEngagementNotFound = isNotFoundError(readinessQuery.error) && route.engagementId !== null;
  // Inside the framework page the pack's title and mark come from the host, with the section as its current tab.
  const pageTitle = embeddedInFramework ? undefined : t("iso27001ISMS");
  const sectionContent = data ? (
    <>
      {route.section === "overview" && (
        <OverviewSection
          data={data}
          onNavigate={(next) => navigate(next)}
        />
      )}

      {route.section === "soa" && (
        <SoaSection
          access={access}
          route={route}
          soaSummary={data.soaSummary}
          canManageSoa={canManageSoa}
          newDraftRequested={newDraftRequested}
          approveRequested={approveSoaRequested}
          onClearExternalRequests={clearExternalRequests}
          onNavigate={navigate}
          onAccessChange={onAccessChange}
        />
      )}

      {route.section === "risks" && (
        <RisksSection
          access={access}
          route={route}
          riskSummary={data.riskSummary}
          canManageRisk={canManageRisk}
          freezeRequested={freezeSnapshotRequested}
          documentMethodRequested={documentMethodRequested}
          onClearExternalRequests={clearExternalRequests}
          onNavigate={navigate}
          onAccessChange={onAccessChange}
        />
      )}

      {route.section === "clauses" && (
        <ClausesSection
          route={route}
          access={access}
          clauses={data.clauses}
          canManageObjectives={canManageObjectives}
          onNavigate={navigate}
          onAccessChange={onAccessChange}
        />
      )}

      {route.section === "traceability" && (
        <TraceabilitySection rows={data.traceability} route={route} onNavigate={navigate} />
      )}

      {route.section === "gaps" && (
        <GapsSection
          access={access}
          gaps={data.gaps}
          hasSoa={hasSoa}
          route={route}
          onNavigate={navigate}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  ) : null;

  return (
    <Page
      type="register"
      title={pageTitle}
      mark={embeddedInFramework ? undefined : { kind: "framework", id: "iso-iec-27001" }}
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      tabs={tabs}
      overlays={evidenceExport.dialog}
      notice={data && readinessQuery.isError && !isEngagementNotFound && !isAuthError(readinessQuery.error) ? (
        <PageFailure
          kind="refresh"
          title={t("iso27001ISMSDataCouldNotBe")}
          description={readinessQuery.dataUpdatedAt > 0 ? undefined : t("showingTheLastLoadedData")}
          loadedAt={readinessQuery.dataUpdatedAt > 0 ? readinessQuery.dataUpdatedAt : undefined}
          isRetrying={readinessQuery.isRefetching}
          onRetry={() => void readinessQuery.refetch()}
        />
      ) : notice}
    >
      {readinessQuery.isLoading && !data ? (
        <PageSkeleton kind="overview" label={t("loadingISO27001ISMS")} />
      ) : isEngagementNotFound ? (
        <PageFailure
          kind="load"
          title={t("auditEngagementNotFoundInThisWorkspace")}
          description={t("theRequestedAuditEngagementFilterIsUnavailable")}
          action={(
            <Button
              label={t("clearEngagementFilter")}
              variant="secondary"
              onClick={() => navigate({ engagementId: null }, true)}
            />
          )}
        />
      ) : readinessQuery.isError && !data ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadISO27001ISMSWorkspace")}
          description={t("tryAgainToLoadReadinessMetricsStatement")}
          onRetry={() => void readinessQuery.refetch()}
        />
      ) : sectionContent ? (
        embeddedInFramework ? sectionContent : (
          <TabPanel id={`iso27001-panel-${route.section}`} aria-label={t("iso27001", { section: route.section })}>
            {sectionContent}
          </TabPanel>
        )
      ) : null}
    </Page>
  );
}
