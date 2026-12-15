import { Button } from "@astryxdesign/core/Button";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { Page, PageFailure, PageHeaderMenu, TabPanel } from "../ui/layout";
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
  ISO27001_DESCRIPTION,
  parseIso27001Route,
  type Iso27001NavigateOptions,
  type Iso27001Route,
  type Iso27001Section,
} from "./route";
import SoaSection from "./SoaSection";
import TraceabilitySection from "./TraceabilitySection";
import { seedIso27001SoaFromAdopted } from "./transport";

const SECTION_TITLES: Record<Iso27001Section, string> = {
  overview: "Overview",
  soa: "Statement of Applicability",
  risks: "Risk assessment",
  clauses: "Clauses 4–10",
  traceability: "Traceability",
  gaps: "Gaps",
};

/**
 * ISO/IEC 27001:2022 ISMS readiness workspace.
 * Hosted inside Frameworks' ISO/IEC 27001 inner sidebar (`embeddedInFramework`), or standalone
 * with its own `TabList`/`TabPanel` sections (`?section=overview|soa|risks|clauses|traceability|gaps`).
 */
export default function Iso27001IsmsWorkspace({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
  embeddedInFramework = false,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
  embeddedInFramework?: boolean;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const route = useMemo(() => parseIso27001Route(search), [search]);
  useRecordTitle(embeddedInFramework ? `${SECTION_TITLES[route.section]} · ISO/IEC 27001` : undefined);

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
      toast.done(`Draft v${created.version.versionNumber} seeded from adopted ISO controls.`);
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
        toast.failed("Adopt ISO 27001 starter controls before seeding from adopted controls.");
      } else if (code === "iso27001_soa_draft_already_exists") {
        toast.failed("An active Statement of Applicability draft already exists.");
        invalidateSoaQueries(queryClient, access);
        if (seedControllerRef.current === controller) {
          seedControllerRef.current = null;
          seedSectionRef.current = null;
          setSeedingSoa(false);
        }
        navigate({ section: "soa" });
      } else {
        toast.failed("Could not seed the Statement of Applicability from adopted controls.");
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
        if (canManageSoa && data.soaSummary.canSeedFromAdopted && !data.soaSummary.activeDraft) {
          return (
            <Button
              label="Start first SoA from adopted ISO controls"
              variant="primary"
              isLoading={seedingSoa}
              onClick={() => void handleSeedSoa()}
            />
          );
        }
        if (data.soaSummary.activeDraft) {
          const draft = data.soaSummary.activeDraft;
          return (
            <Button
              label="Continue SoA draft"
              variant="primary"
              onClick={() => navigate({ section: "soa", version: draft.id, entry: null })}
            />
          );
        }
        if (!data.soaSummary.latestApproved && canManageSoa) {
          return (
            <Button
              label="Start Statement of Applicability"
              variant="primary"
              onClick={() => navigate({ section: "soa" })}
            />
          );
        }
        if (data.gaps.length > 0) {
          return (
            <Button
              label="Review open gaps"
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
              label={viewingOtherVersion ? `Approve draft v${draft.versionNumber}` : "Approve version"}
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
              label="Start first SoA from adopted ISO controls"
              variant="primary"
              isLoading={seedingSoa}
              onClick={() => void handleSeedSoa()}
            />
          );
        }
        if (!data.soaSummary.activeDraft && canManageSoa) {
          return (
            <Button
              label="New draft"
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
            label="Freeze snapshot"
            variant="primary"
            onClick={(event) => {
              event.currentTarget.focus();
              setFreezeSnapshotRequested(true);
            }}
          />
        ) : (
          <Button
            label="Document method"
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
  }, [data, route.section, route.version, canManageSoa, canApproveSoa, canManageRisk, seedingSoa, handleSeedSoa, navigate]);

  // While no method is documented the page's one primary is Document method, and freezing a snapshot (which the server
  // allows without one) waits in the header's "..." for the same members.
  const secondaryActions = data && route.section === "risks" && canManageRisk && !data.riskSummary.methodDocumented ? (
    <PageHeaderMenu
      label="More risk assessment actions"
      items={[{ label: "Freeze snapshot", onClick: () => setFreezeSnapshotRequested(true) }]}
    />
  ) : undefined;

  const hasSoa = Boolean(data?.soaSummary.latestApproved || data?.soaSummary.activeDraft);
  const showStandaloneGapsCount = Boolean(data && (hasSoa || data.gaps.length > 0));

  const tabs = embeddedInFramework ? undefined : (
    <TabList
      value={route.section}
      onChange={(value) => {
        navigate({ section: value as Iso27001Section }, true);
      }}
      aria-label="ISO 27001 ISMS sections"
    >
      <Tab value="overview" label="Overview" />
      <Tab value="soa" label="Statement of Applicability" />
      <Tab value="risks" label="Risk assessment" />
      <Tab value="clauses" label="Clauses 4–10" />
      <Tab value="traceability" label="Traceability" />
      <Tab value="gaps" label={showStandaloneGapsCount && data ? `Gaps (${data.gaps.length})` : "Gaps"} />
    </TabList>
  );

  const isEngagementNotFound = isNotFoundError(readinessQuery.error) && route.engagementId !== null;
  // Inside the framework page the pack's title and mark come from the host, with the section as its current tab.
  const pageTitle = embeddedInFramework ? undefined : "ISO 27001 ISMS";
  const pageDescription = embeddedInFramework
    ? (route.section === "overview" ? ISO27001_DESCRIPTION : undefined)
    : ISO27001_DESCRIPTION;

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
      description={pageDescription}
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      tabs={tabs}
      notice={data && readinessQuery.isError && !isEngagementNotFound && !isAuthError(readinessQuery.error) ? (
        <PageFailure
          kind="refresh"
          title="ISO 27001 ISMS data could not be refreshed"
          description={readinessQuery.dataUpdatedAt > 0 ? undefined : "Showing the last loaded data."}
          loadedAt={readinessQuery.dataUpdatedAt > 0 ? readinessQuery.dataUpdatedAt : undefined}
          isRetrying={readinessQuery.isRefetching}
          onRetry={() => void readinessQuery.refetch()}
        />
      ) : undefined}
    >
      {readinessQuery.isLoading && !data ? (
        <PageSkeleton kind="register" label="Loading ISO 27001 ISMS" />
      ) : isEngagementNotFound ? (
        <PageFailure
          kind="load"
          title="Audit engagement not found in this workspace"
          description="The requested audit engagement filter is unavailable. View workspace-wide ISMS readiness instead."
          action={(
            <Button
              label="Clear engagement filter"
              variant="secondary"
              onClick={() => navigate({ engagementId: null }, true)}
            />
          )}
        />
      ) : readinessQuery.isError && !data ? (
        <PageFailure
          kind="load"
          title="Could not load ISO 27001 ISMS workspace"
          description="Try again to load readiness metrics, Statement of Applicability status, risks, clauses, and gaps."
          onRetry={() => void readinessQuery.refetch()}
        />
      ) : sectionContent ? (
        embeddedInFramework ? sectionContent : (
          <TabPanel id={`iso27001-panel-${route.section}`} aria-label={`ISO 27001 ${route.section}`}>
            {sectionContent}
          </TabPanel>
        )
      ) : null}
    </Page>
  );
}
