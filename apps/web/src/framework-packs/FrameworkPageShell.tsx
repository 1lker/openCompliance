import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import Iso27001IsmsWorkspace from "../iso27001-isms/Iso27001IsmsWorkspace";
import { iso27001IsmsKeys, iso27001ReadinessQuery } from "../iso27001-isms/queries";
import { ISO27001_PACK_KEY, parseIso27001Route, type Iso27001Section } from "../iso27001-isms/route";
import { workspaceHref } from "../routes/paths";
import { ShellActionsContext, useOwnPageHeader, useShellActions } from "../routes/workspaceRouteContext";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { starterKeys } from "../starter-controls/queries";
import { useIsCompact } from "../ui/breakpoints";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, NavigationRoot, Page, PageFailure } from "../ui/layout";
import { InnerNavLayout } from "../ui/layout/InnerNavLayout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { ActivateFrameworksDialog } from "./ActivateFrameworksDialog";
import FrameworkApplicabilitySection, { frameworkApplicabilityHref } from "./FrameworkApplicabilitySection";
import GapView from "./GapView";
import { packHref } from "./pack-display";
import { packKeys, packsQuery } from "./queries";
import { parseMissingPart } from "./Readiness";
import { REQUIREMENT_FACETS } from "./requirementDetails";
import { packKey, parsePackKey, setActivation, type PackKey, type PackSummary } from "./transport";
import { isScopeFailure } from "./useFrameworkPacks";

export type IsoFrameworkSection = Iso27001Section | "requirements";

const ISO_FRAMEWORK_SECTIONS: readonly { id: IsoFrameworkSection; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "soa", label: "SoA" },
  { id: "risks", label: "Risks" },
  { id: "clauses", label: "Clauses 4–10" },
  { id: "traceability", label: "Traceability" },
  { id: "gaps", label: "Gaps" },
  { id: "requirements", label: "Requirements" },
];

const ISO_SECTION_IDS: ReadonlySet<string> = new Set(ISO_FRAMEWORK_SECTIONS.map((section) => section.id));

const ISO_SECTION_LABELS: Record<IsoFrameworkSection, string> = {
  overview: "Overview",
  soa: "SoA",
  risks: "Risks",
  clauses: "Clauses 4–10",
  traceability: "Traceability",
  gaps: "Gaps",
  requirements: "Requirements",
};

const REQUIREMENT_TREE_PARAMS: readonly string[] = [
  "requirement",
  "missing",
  "period",
  "q",
  "state",
  ...REQUIREMENT_FACETS,
];

/** True when `pack` is the shipped ISO/IEC 27001:2022 framework pack. */
export function isIso27001Pack(pack: PackKey): boolean {
  return pack.origin === ISO27001_PACK_KEY.origin
    && pack.framework === ISO27001_PACK_KEY.framework
    && pack.edition === ISO27001_PACK_KEY.edition;
}

function isIsoFrameworkSection(value: string | null): value is IsoFrameworkSection {
  return value !== null && ISO_SECTION_IDS.has(value);
}

function hasRequirementTreeParam(params: URLSearchParams): boolean {
  return REQUIREMENT_TREE_PARAMS.some((key) => {
    const value = params.get(key);
    return value !== null && value.length > 0;
  });
}

function resolveIsoSection(params: URLSearchParams): IsoFrameworkSection {
  const explicit = params.get("section");
  if (isIsoFrameworkSection(explicit)) return explicit;
  if (hasRequirementTreeParam(params)) return "requirements";
  return "overview";
}

export type FrameworkPageShellProps = {
  access: WorkspaceAccess;
  pack: PackKey;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
  onAddStarter: () => void;
  additions: number;
};

/**
 * Host shell for any individual framework page (`/frameworks?pack=<origin>/<framework>/<edition>`):
 * - Inactive pack: shows an activation record page with ZERO inner sidebar (critical for ISO/IEC 27001).
 * - Active ISO/IEC 27001: hosts the 7-section `InnerNavLayout` (`Overview`, `SoA`, `Risks`, `Clauses 4–10`,
 *   `Traceability`, `Gaps`, `Requirements`) over `Iso27001IsmsWorkspace` and `GapView`.
 * - Any other active framework: hosts `Requirements` and `Applicability` tabs via `PageHostProvider.areaTabs`.
 */
export default function FrameworkPageShell({
  access,
  pack,
  search,
  onNavigateSearch,
  onAccessChange,
  onAddStarter,
  additions,
}: FrameworkPageShellProps) {
  useOwnPageHeader(true);
  const parentShellActions = useShellActions();
  const childShellActions = useMemo(
    () => ({ ...parentShellActions, onOwnPageHeader: () => undefined }),
    [parentShellActions],
  );
  const queryClient = useQueryClient();
  const isCompact = useIsCompact();
  const toast = useActionToast();
  const packs = useQuery(packsQuery(access));
  const targetKey = packKey(pack);
  const isIso = isIso27001Pack(pack);
  const params = useMemo(() => new URLSearchParams(search), [search]);
  const isoRoute = useMemo(() => parseIso27001Route(search), [search]);
  const cachedIsoReadiness = useQuery({
    ...iso27001ReadinessQuery(access, isoRoute.engagementId),
    enabled: false,
  });

  const [activateOpen, setActivateOpen] = useState(false);
  const requests = useRef(new Map<string, string>());
  const toastFrame = useRef<number | null>(null);

  useEffect(() => () => {
    if (toastFrame.current !== null) window.cancelAnimationFrame(toastFrame.current);
  }, []);

  const showToastAfterDialogClose = useCallback((show: () => void) => {
    if (toastFrame.current !== null) window.cancelAnimationFrame(toastFrame.current);
    toastFrame.current = window.requestAnimationFrame(() => {
      toastFrame.current = null;
      show();
    });
  }, []);

  const scopeFailure = packs.error && isScopeFailure(packs.error) ? packs.error : undefined;
  useEffect(() => {
    if (scopeFailure && !isAuthError(scopeFailure)) {
      onAccessChange(scopeFailure instanceof ApiError ? scopeFailure : undefined);
    }
  }, [scopeFailure, onAccessChange]);

  const packSummary = useMemo(
    () => packs.data?.find((candidate) => packKey(candidate) === targetKey),
    [packs.data, targetKey],
  );

  useEffect(() => {
    setActivateOpen(false);
  }, [targetKey, packSummary?.active]);

  useRecordTitle(
    packs.data && !packSummary
      ? "Framework unavailable"
      : packSummary && !packSummary.active
        ? packSummary.name
        : undefined,
  );

  const activateMutation = useMutation({
    mutationFn: (target: PackSummary) => {
      const key = `${packKey(target)}:true`;
      const requestId = requests.current.get(key) ?? createRequestId();
      requests.current.set(key, requestId);
      return setActivation(access, target, true, requestId, withRequestTimeout());
    },
    onSuccess: (updated, target) => {
      requests.current.delete(`${packKey(target)}:true`);
      queryClient.setQueryData<PackSummary[]>(packKeys.list(access), (current) =>
        current?.map((candidate) => (packKey(candidate) === packKey(updated) ? updated : candidate)));
      void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
      if (isIso27001Pack(updated)) {
        void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
      }
      setActivateOpen(false);
      showToastAfterDialogClose(() => toast.done(`${updated.name} activated.`));
    },
    onError: (failure) => {
      if (!isScopeFailure(failure)) return;
      setActivateOpen(false);
      if (!isAuthError(failure)) onAccessChange(failure instanceof ApiError ? failure : undefined);
    },
  });

  const handleIsoGapNavigateSearch = useCallback(
    (nextSearch: string, options?: NavigateSearchOptions) => {
      const nextParams = new URLSearchParams(nextSearch);
      const nextPack = parsePackKey(nextParams.get("pack"));
      if (nextPack && isIso27001Pack(nextPack) && !nextParams.has("section")) {
        nextParams.set("section", "requirements");
      }
      onNavigateSearch(`?${nextParams}`, options);
    },
    [onNavigateSearch],
  );

  const handleIsoRequirementBreadcrumbClick = useCallback(
    (event: MouseEvent) => {
      if (
        event.defaultPrevented
        || event.button !== 0
        || event.metaKey
        || event.ctrlKey
        || event.shiftKey
        || event.altKey
      ) {
        return;
      }
      if (!(event.target instanceof Element)) return;
      const link = event.target.closest<HTMLAnchorElement>('nav[aria-label="Requirement navigation"] a[href]');
      if (!link || link.hasAttribute("download") || (link.target && link.target !== "_self")) return;
      const destination = new URL(link.href, window.location.origin);
      if (
        destination.origin !== window.location.origin
        || destination.pathname.replace(/\/+$/, "") !== workspaceHref("frameworks")
        || destination.hash
      ) {
        return;
      }
      if (
        destination.searchParams.get("pack") !== targetKey
        || destination.searchParams.has("section")
        || destination.searchParams.has("requirement")
      ) {
        return;
      }
      event.preventDefault();
      const nextParams = new URLSearchParams({ view: "frameworks" });
      for (const [key, value] of destination.searchParams) {
        if (key === "view") continue;
        nextParams.append(key, value);
      }
      nextParams.set("section", "requirements");
      onNavigateSearch(`?${nextParams}`, { settled: true });
    },
    [onNavigateSearch, targetKey],
  );

  const engagementId = isoRoute.engagementId;
  const isoSectionHref = useCallback(
    (sectionId: IsoFrameworkSection) => {
      const nextParams = new URLSearchParams({
        pack: targetKey,
        section: sectionId,
      });
      if (sectionId !== "requirements" && engagementId) {
        nextParams.set("engagementId", engagementId);
      }
      return workspaceHref("frameworks", nextParams);
    },
    [engagementId, targetKey],
  );

  const selectIsoSection = useCallback(
    (sectionId: string) => {
      const nextSection: IsoFrameworkSection = isIsoFrameworkSection(sectionId) ? sectionId : "overview";
      const nextParams = new URLSearchParams({
        view: "frameworks",
        pack: targetKey,
        section: nextSection,
      });
      if (nextSection !== "requirements" && engagementId) {
        nextParams.set("engagementId", engagementId);
      }
      onNavigateSearch(`?${nextParams}`, { settled: true });
    },
    [engagementId, onNavigateSearch, targetKey],
  );

  const frameworksBaseBreadcrumbs = useMemo(
    () => [
      { label: "Program" },
      { label: "Frameworks", href: workspaceHref("frameworks") },
    ],
    [],
  );

  if (packs.isPending && !packs.data) {
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <Breadcrumbs label="Framework navigation">
            <BreadcrumbItem>Program</BreadcrumbItem>
            <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
            <BreadcrumbItem isCurrent>Framework</BreadcrumbItem>
          </Breadcrumbs>
          <PageSkeleton kind="record" label="Loading framework" />
        </ContentStack>
      </Page>
    );
  }

  if (scopeFailure) {
    return (
      <PageHostProvider areaBreadcrumbs={frameworksBaseBreadcrumbs}>
        <Page
          type="record"
          title="Framework unavailable"
          breadcrumbs={(
            <Breadcrumbs label="Framework navigation">
              <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
              <BreadcrumbItem isCurrent>Framework unavailable</BreadcrumbItem>
            </Breadcrumbs>
          )}
        >
          <EmptyState
            title="Frameworks unavailable"
            headingLevel={2}
            description="Recheck access to reload, or ask a workspace administrator to confirm your access."
            actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
          />
        </Page>
      </PageHostProvider>
    );
  }

  if (packs.isError && !packs.data) {
    return (
      <PageHostProvider areaBreadcrumbs={frameworksBaseBreadcrumbs}>
        <Page
          type="record"
          title="Framework"
          breadcrumbs={(
            <Breadcrumbs label="Framework navigation">
              <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
              <BreadcrumbItem isCurrent>Framework</BreadcrumbItem>
            </Breadcrumbs>
          )}
        >
          <PageFailure
            kind="load"
            title="Could not load frameworks."
            onRetry={() => void packs.refetch()}
          />
        </Page>
      </PageHostProvider>
    );
  }

  if (!packSummary) {
    return (
      <PageHostProvider areaBreadcrumbs={frameworksBaseBreadcrumbs}>
        <Page
          type="record"
          title="Framework unavailable"
          breadcrumbs={(
            <Breadcrumbs label="Framework navigation">
              <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
              <BreadcrumbItem isCurrent>Framework unavailable</BreadcrumbItem>
            </Breadcrumbs>
          )}
        >
          <EmptyState
            title="Framework unavailable"
            headingLevel={2}
            description="This framework is not available in the current workspace."
            actions={<Link href={workspaceHref("frameworks")} hasUnderline>All frameworks</Link>}
          />
        </Page>
      </PageHostProvider>
    );
  }

  // Case A — Pack is INACTIVE: render activation page with ZERO inner sidebar.
  if (!packSummary.active) {
    const canActivate =
      access.workspaceId !== "demo"
      && meets(access, "program_management:workspace");
    const inactiveDescription = isIso
      ? "Activate ISO/IEC 27001 to track requirements and readiness and open its ISMS workspace — Overview, Statement of Applicability, Risks, Clauses 4–10, Traceability, Gaps, and Requirements. Activating creates no controls and changes none."
      : "Activate this framework to track requirement readiness and review workspace-wide applicability statements.";

    return (
      <PageHostProvider
        areaBreadcrumbs={[
          { label: "Program" },
          { label: "Frameworks", href: workspaceHref("frameworks") },
          { label: packSummary.name },
        ]}
      >
        <Page
          type="record"
          title={packSummary.name}
          mark={{ kind: "framework", id: packSummary.framework }}
          breadcrumbs={(
            <Breadcrumbs label="Framework navigation">
              <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
              <BreadcrumbItem isCurrent>{packSummary.name}</BreadcrumbItem>
            </Breadcrumbs>
          )}
          notice={packs.isError ? (
            <PageFailure
              kind="refresh"
              title="Could not refresh frameworks."
              description={packs.dataUpdatedAt > 0 ? undefined : "Showing the last loaded framework details."}
              loadedAt={packs.dataUpdatedAt > 0 ? packs.dataUpdatedAt : undefined}
              isRetrying={packs.isRefetching}
              onRetry={() => void packs.refetch()}
            />
          ) : undefined}
          facts={(
            <Facts
              placement="page"
              aria-label="Framework summary"
              items={[
                { label: "Edition", value: <Text>{packSummary.edition}</Text> },
                { label: "Requirements", value: <Text hasTabularNumbers>{packSummary.requirementCount}</Text> },
                { label: "Status", value: <LifecycleText kind="framework" state="not_active" /> },
              ]}
            />
          )}
          primaryAction={canActivate ? (
            <Button
              label={`Activate ${packSummary.name}`}
              variant="primary"
              isLoading={activateMutation.isPending}
              onClick={() => {
                toast.clearFailures();
                activateMutation.reset();
                setActivateOpen(true);
              }}
            />
          ) : undefined}
          overlays={activateOpen ? (
            <ActivateFrameworksDialog
              names={[packSummary.name]}
              isBusy={activateMutation.isPending}
              error={activateMutation.isError && !isScopeFailure(activateMutation.error)
                ? `Could not activate ${packSummary.name}. Nothing was changed.`
                : undefined}
              onConfirm={() => activateMutation.mutate(packSummary)}
              onCancel={() => {
                setActivateOpen(false);
                activateMutation.reset();
              }}
            />
          ) : undefined}
        >
          <EmptyState
            title={`${packSummary.name} is not active`}
            headingLevel={2}
            description={inactiveDescription}
            actions={<Link href={workspaceHref("frameworks")} hasUnderline>All frameworks</Link>}
          />
        </Page>
      </PageHostProvider>
    );
  }

  // Case B — ISO/IEC 27001 is ACTIVE: render inner sidebar with all 6 ISMS sections + Requirements.
  if (isIso) {
    const activeIsoSection = resolveIsoSection(params);
    const activeIsoSectionLabel = ISO_SECTION_LABELS[activeIsoSection];
    const isoGapsCount = cachedIsoReadiness.data?.gaps.length;

    return (
      <ShellActionsContext.Provider value={childShellActions}>
        <InnerNavLayout
          label="ISO/IEC 27001 sections"
          heading={packSummary.name}
          mark={{ kind: "framework", id: "iso-iec-27001" }}
          groups={[
            {
              id: "iso",
              items: ISO_FRAMEWORK_SECTIONS.map((section) => ({
                id: section.id,
                label: section.label,
                href: isoSectionHref(section.id),
                endContent:
                  section.id === "gaps" && isoGapsCount !== undefined
                    ? <Text type="supporting" hasTabularNumbers>{isoGapsCount}</Text>
                    : undefined,
              })),
            },
          ]}
          activeId={activeIsoSection}
          onSelect={selectIsoSection}
        >
          <PageHostProvider
            title={isCompact && activeIsoSection !== "requirements" ? packSummary.name : undefined}
            mark={isCompact ? { kind: "framework", id: "iso-iec-27001" } : undefined}
            fallbackTitle={activeIsoSection === "requirements" ? packSummary.name : undefined}
            fallbackMark={activeIsoSection === "requirements" ? { kind: "framework", id: packSummary.framework } : undefined}
            areaBreadcrumbs={[
              { label: "Program" },
              { label: "Frameworks", href: workspaceHref("frameworks") },
              { label: packSummary.name, href: isoSectionHref("overview") },
            ]}
            breadcrumbSuffix={isCompact ? undefined : activeIsoSectionLabel}
          >
            {activeIsoSection === "requirements" ? (
              <NavigationRoot onClick={handleIsoRequirementBreadcrumbClick}>
                <GapView
                  access={access}
                  pack={pack}
                  search={search}
                  requirement={params.get("requirement")}
                  missing={parseMissingPart(params.get("missing"))}
                  period={params.get("period")}
                  onNavigateSearch={handleIsoGapNavigateSearch}
                  onAccessChange={onAccessChange}
                  onAddStarter={onAddStarter}
                  additions={additions}
                />
              </NavigationRoot>
            ) : (
              <Iso27001IsmsWorkspace
                access={access}
                search={search}
                embeddedInFramework
                onNavigateSearch={onNavigateSearch}
                onAccessChange={onAccessChange}
              />
            )}
          </PageHostProvider>
        </InnerNavLayout>
      </ShellActionsContext.Provider>
    );
  }

  // Case C — Any other ACTIVE framework: Requirements and Applicability tabs in place.
  const activeTab: "requirements" | "applicability" =
    params.get("tab") === "applicability" ? "applicability" : "requirements";
  const viewingStatement = activeTab === "applicability" && params.has("statement");
  const frameworkTabs = (
    <TabList
      value={activeTab}
      onChange={() => undefined}
      hasDivider={false}
      aria-label={`${packSummary.name} sections`}
    >
      <Tab value="requirements" label="Requirements" href={packHref(pack)} />
      <Tab value="applicability" label="Applicability" href={frameworkApplicabilityHref(pack)} />
    </TabList>
  );

  return (
    <ShellActionsContext.Provider value={childShellActions}>
      <PageHostProvider
        fallbackTitle={viewingStatement ? undefined : packSummary.name}
        fallbackMark={viewingStatement ? undefined : { kind: "framework", id: packSummary.framework }}
        areaBreadcrumbs={[
          { label: "Program" },
          { label: "Frameworks", href: workspaceHref("frameworks") },
          { label: packSummary.name, href: packHref(pack) },
        ]}
        breadcrumbSuffix={activeTab === "applicability" && !viewingStatement ? "Applicability" : undefined}
        areaTabs={viewingStatement ? undefined : frameworkTabs}
      >
        {activeTab === "applicability" ? (
          <FrameworkApplicabilitySection
            access={access}
            pack={packSummary}
            search={search}
            onNavigateSearch={onNavigateSearch}
            onAccessChange={onAccessChange}
          />
        ) : (
          <GapView
            access={access}
            pack={pack}
            search={search}
            requirement={params.get("requirement")}
            missing={parseMissingPart(params.get("missing"))}
            period={params.get("period")}
            onNavigateSearch={onNavigateSearch}
            onAccessChange={onAccessChange}
            onAddStarter={onAddStarter}
            additions={additions}
          />
        )}
      </PageHostProvider>
    </ShellActionsContext.Provider>
  );
}
