import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { workspaceHref } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { Page, TabPanel } from "../ui/layout";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import ClausesSection from "./ClausesSection";
import GapsSection from "./GapsSection";
import OverviewSection from "./OverviewSection";
import {
  invalidateSoaQueries,
  iso27001IsmsKeys,
  iso27001ReadinessQuery,
} from "./queries";
import RisksSection from "./RisksSection";
import {
  buildIso27001Search,
  ISO27001_DESCRIPTION,
  parseIso27001Route,
  type Iso27001Route,
  type Iso27001Section,
} from "./route";
import SoaSection from "./SoaSection";
import TraceabilitySection from "./TraceabilitySection";
import { Iso27001ApiError, seedIso27001SoaFromAdopted } from "./transport";

/**
 * ISO/IEC 27001:2022 ISMS readiness workspace (`/iso-27001`).
 * Uses `Page` (`overview` on the Overview tab, `register` on register tabs) with URL-synced
 * `TabList`/`TabPanel` sections (`?section=overview|soa|risks|clauses|traceability|gaps`).
 */
export default function Iso27001IsmsWorkspace({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const route = useMemo(() => parseIso27001Route(search), [search]);

  const canManageSoa = reachesSection(access, "manageIso27001Soa");
  const canApproveSoa = reachesSection(access, "approveIso27001Soa");
  const canManageRisk = reachesSection(access, "manageRiskAssessment");
  const canManageObjectives = reachesSection(access, "manageIsmsObjectives");

  const [seedingSoa, setSeedingSoa] = useState(false);
  const [newDraftRequested, setNewDraftRequested] = useState(false);
  const [approveSoaRequested, setApproveSoaRequested] = useState(false);
  const [freezeSnapshotRequested, setFreezeSnapshotRequested] = useState(false);
  const [addObjectiveRequested, setAddObjectiveRequested] = useState(false);

  const navigate = useCallback(
    (next: Partial<Iso27001Route>, replace = false) => {
      onNavigateSearch(buildIso27001Search({ ...route, ...next }), { replace });
    },
    [onNavigateSearch, route],
  );

  const clearExternalRequests = useCallback(() => {
    setNewDraftRequested(false);
    setApproveSoaRequested(false);
    setFreezeSnapshotRequested(false);
    setAddObjectiveRequested(false);
  }, []);

  const readinessQuery = useQuery(iso27001ReadinessQuery(access, route.engagementId));

  useEffect(() => {
    const err = readinessQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
      onAccessChange(err);
    }
  }, [readinessQuery.error, onAccessChange]);

  const data = readinessQuery.data;

  const handleSeedSoaFromOverview = useCallback(async () => {
    if (seedingSoa) return;
    setSeedingSoa(true);
    const controller = new AbortController();
    try {
      const created = await seedIso27001SoaFromAdopted(
        access,
        null,
        createRequestId("soa-seed"),
        controller.signal,
      );
      queryClient.setQueryData(iso27001IsmsKeys.soaDetail(access, created.version.id), created);
      invalidateSoaQueries(queryClient, access, created.version.id);
      navigate({ section: "soa", version: created.version.id });
      toast.done(`Draft v${created.version.versionNumber} seeded from adopted ISO controls.`);
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof Iso27001ApiError && failure.code === "iso27001_no_adopted_controls") {
        toast.failed("Adopt ISO 27001 starter controls before seeding from adopted controls.");
      } else if (failure instanceof Iso27001ApiError && failure.code === "iso27001_soa_draft_already_exists") {
        toast.failed("An active Statement of Applicability draft already exists.");
        invalidateSoaQueries(queryClient, access);
        navigate({ section: "soa" });
      } else {
        toast.failed("Could not seed the Statement of Applicability from adopted controls.");
      }
    } finally {
      setSeedingSoa(false);
    }
  }, [access, navigate, onAccessChange, queryClient, seedingSoa, toast]);

  const primaryAction = useMemo(() => {
    if (!data) return undefined;
    switch (route.section) {
      case "overview":
        if (!data.packActivated) {
          return <Button label="Open Frameworks" variant="primary" href={workspaceHref("frameworks")} />;
        }
        if (canManageSoa && data.soaSummary.canSeedFromAdopted && !data.soaSummary.activeDraft) {
          return (
            <Button
              label="Start first SoA from adopted ISO controls"
              variant="primary"
              isLoading={seedingSoa}
              onClick={() => void handleSeedSoaFromOverview()}
            />
          );
        }
        return undefined;
      case "soa":
        if (data.soaSummary.activeDraft && canApproveSoa) {
          return (
            <Button
              label="Approve version"
              variant="primary"
              onClick={() => setApproveSoaRequested(true)}
            />
          );
        }
        if (!data.soaSummary.activeDraft && canManageSoa) {
          return (
            <Button
              label="New draft"
              variant="primary"
              onClick={() => setNewDraftRequested(true)}
            />
          );
        }
        return undefined;
      case "risks":
        return canManageRisk ? (
          <Button
            label="Freeze snapshot"
            variant="primary"
            onClick={() => setFreezeSnapshotRequested(true)}
          />
        ) : undefined;
      case "clauses":
        return canManageObjectives ? (
          <Button
            label="Add objective"
            variant="primary"
            onClick={() => setAddObjectiveRequested(true)}
          />
        ) : undefined;
      case "traceability":
      case "gaps":
        return undefined;
    }
  }, [data, route.section, canManageSoa, canApproveSoa, canManageRisk, canManageObjectives, seedingSoa, handleSeedSoaFromOverview]);

  const tabs = (
    <TabList
      value={route.section}
      onChange={(value) => {
        const next = value as Iso27001Section;
        navigate({ section: next, snapshot: next === "risks" ? route.snapshot : null }, true);
      }}
      aria-label="ISO 27001 ISMS sections"
    >
      <Tab value="overview" label="Overview" />
      <Tab value="soa" label={narrow ? "SoA" : "Statement of Applicability"} />
      <Tab value="risks" label={narrow ? "Risks" : "Risk assessment"} />
      <Tab value="clauses" label={narrow ? "Clauses" : "ISMS clauses 4–10"} />
      <Tab value="traceability" label="Traceability" />
      <Tab value="gaps" label={data ? `Gaps (${data.gaps.length})` : "Gaps"} />
    </TabList>
  );

  const pageType = route.section === "overview" ? "overview" : "register";
  const isEngagementNotFound = readinessQuery.error instanceof ApiError
    && readinessQuery.error.status === 404
    && route.engagementId !== null;

  return (
    <Page
      type={pageType}
      title="ISO 27001 ISMS"
      mark={{ kind: "framework", id: "iso-iec-27001" }}
      description={ISO27001_DESCRIPTION}
      primaryAction={primaryAction}
      tabs={tabs}
      notice={data && readinessQuery.isError ? (
        <Banner
          status="warning"
          role="status"
          title="ISO 27001 ISMS data could not be refreshed"
          description="Showing the last loaded data."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void readinessQuery.refetch()} />}
        />
      ) : undefined}
    >
      {readinessQuery.isLoading && !data ? (
        <PageSkeleton kind={pageType} label="Loading ISO 27001 ISMS" />
      ) : isEngagementNotFound ? (
        <Banner
          status="error"
          role="alert"
          title="Audit engagement not found in this workspace"
          description="The requested audit engagement filter is unavailable. View workspace-wide ISMS readiness instead."
          endContent={(
            <Button
              label="Clear engagement filter"
              variant="secondary"
              onClick={() => navigate({ engagementId: null }, true)}
            />
          )}
        />
      ) : readinessQuery.isError && !data ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load ISO 27001 ISMS workspace"
          description="Try again to load readiness metrics, Statement of Applicability status, risks, clauses, and gaps."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void readinessQuery.refetch()} />}
        />
      ) : data ? (
        <TabPanel id={`iso27001-panel-${route.section}`} aria-label={`ISO 27001 ${route.section}`}>
          {route.section === "overview" && (
            <OverviewSection
              data={data}
              canManageSoa={canManageSoa}
              seedingSoa={seedingSoa}
              onSeedSoa={() => void handleSeedSoaFromOverview()}
              onNavigate={(next) => navigate(next)}
            />
          )}

          {route.section === "soa" && (
            <SoaSection
              access={access}
              route={route}
              soaSummary={data.soaSummary}
              canManageSoa={canManageSoa}
              canApproveSoa={canApproveSoa}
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
              onClearExternalRequests={clearExternalRequests}
              onNavigate={navigate}
              onAccessChange={onAccessChange}
            />
          )}

          {route.section === "clauses" && (
            <ClausesSection
              access={access}
              clauses={data.clauses}
              canManageObjectives={canManageObjectives}
              addObjectiveRequested={addObjectiveRequested}
              onClearExternalRequests={clearExternalRequests}
              onNavigate={navigate}
              onAccessChange={onAccessChange}
            />
          )}

          {route.section === "traceability" && (
            <TraceabilitySection rows={data.traceability} />
          )}

          {route.section === "gaps" && (
            <GapsSection gaps={data.gaps} route={route} onNavigate={navigate} />
          )}
        </TabPanel>
      ) : null}
    </Page>
  );
}
