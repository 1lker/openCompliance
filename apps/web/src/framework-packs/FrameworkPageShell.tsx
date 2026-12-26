import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { packListName } from "./frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { myWorkKeys } from "../my-work/queries";
import { testSelectionKeys } from "../settings/testSelection";
import GdprOverview from "../gdpr/GdprOverview";
import { gdprKeys } from "../gdpr/queries";
import { isGdprFramework } from "../gdpr/transport";
import AssessmentsPage from "../hipaa-risk-assessment/AssessmentsPage";
import { isHipaaPack, RISK_ASSESSMENT_TAB, riskAssessmentTabHref } from "../hipaa-risk-assessment/route";
import Iso27001IsmsWorkspace from "../iso27001-isms/Iso27001IsmsWorkspace";
import { iso27001IsmsKeys, iso27001ReadinessQuery, iso27001SoaListQuery } from "../iso27001-isms/queries";
import { ISO27001_PACK_KEY, parseIso27001Route, type Iso27001Section } from "../iso27001-isms/route";
import { workspaceHref } from "../routes/paths";
import { ShellActionsContext, useOwnPageHeader, useShellActions } from "../routes/workspaceRouteContext";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { starterKeys } from "../starter-controls/queries";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { AreaNav, Facts, Page, PageFailure } from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { meets } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { StarterOpenTarget } from "../starter-controls/starterRoute";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { ActivateFrameworksDialog } from "./ActivateFrameworksDialog";
import { ControlSuggestionsNotice, useControlSuggestions } from "./ControlSuggestions";
import FrameworkApplicabilitySection, { frameworkApplicabilityHref } from "./FrameworkApplicabilitySection";
import { FrameworkNotFound } from "./FrameworkNotFound";
import { InactivePackPreviewBody } from "./FrameworkPreviewPeek";
import GapView from "./GapView";
import { packHref } from "./pack-display";
import { packKeys, packsQuery } from "./queries";
import { parseMissingPart } from "./Readiness";
import { REQUIREMENT_FACETS } from "./requirementDetails";
import { packKey, parsePackKey, setActivation, type PackKey, type PackSummary } from "./transport";
import { isScopeFailure } from "./useFrameworkPacks";
import { PageUnavailable } from "../routes/ViewUnavailable";

export type IsoFrameworkSection = Iso27001Section | "requirements";

const ISO_FRAMEWORK_SECTIONS: readonly { id: IsoFrameworkSection; label: string }[] = [
  { id: "overview", get label() { return translate("overview"); } },
  { id: "soa", get label() { return translate("statementOfApplicability"); } },
  { id: "risks", get label() { return translate("riskAssessment"); } },
  { id: "clauses", get label() { return translate("clauses410"); } },
  { id: "traceability", get label() { return translate("traceability"); } },
  { id: "gaps", get label() { return translate("gaps"); } },
  { id: "requirements", get label() { return translate("requirements"); } },
];

const ISO_SECTION_IDS: ReadonlySet<string> = new Set(ISO_FRAMEWORK_SECTIONS.map((section) => section.id));

const ISO_SECTION_LABELS: Record<IsoFrameworkSection, string> = {
  get overview() { return translate("overview"); },
  get soa() { return translate("statementOfApplicability"); },
  get risks() { return translate("riskAssessment"); },
  get clauses() { return translate("clauses410"); },
  get traceability() { return translate("traceability"); },
  get gaps() { return translate("gaps"); },
  get requirements() { return translate("requirements"); },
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

/** True when `pack` is a shipped GDPR pack (EU or UK), whose page opens on the GDPR overview. */
export function isGdprPack(pack: PackKey): boolean {
  return pack.origin === "shipped" && isGdprFramework(pack.framework);
}

type FrameworkTab = "overview" | "requirements" | "applicability";

/**
 * The tab of an active non-ISO framework page: `tab=applicability`, else Requirements. A GDPR pack opens on its
 * Overview unless the URL names Requirements (`tab=requirements`) or carries a requirement tree parameter.
 */
function resolveFrameworkTab(pack: PackKey, params: URLSearchParams): FrameworkTab {
  const tab = params.get("tab");
  if (tab === "applicability") return "applicability";
  if (!isGdprPack(pack)) return "requirements";
  if (tab === "requirements" || hasRequirementTreeParam(params)) return "requirements";
  return "overview";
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
  onAddStarter: (target?: StarterOpenTarget) => void;
  additions: number;
};

/**
 * Host shell for any individual framework page (`/frameworks?pack=<origin>/<framework>/<edition>`):
 * - Inactive pack: shows an activation record page with ZERO inner sidebar (critical for ISO/IEC 27001).
 * - Active ISO/IEC 27001: the pack's title and mark over 7 link tabs (`Overview`, `SoA`, `Risks`, `Clauses 4–10`,
 *   `Traceability`, `Gaps`, `Requirements`) via `PageHostProvider.areaTabs`, over `Iso27001IsmsWorkspace` and `GapView`.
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
  const { t } = useTranslation("controls-frameworks");
  useOwnPageHeader(true);
  const parentShellActions = useShellActions();
  const childShellActions = useMemo(
    () => ({ ...parentShellActions, onOwnPageHeader: () => undefined }),
    [parentShellActions],
  );
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const packs = useQuery(packsQuery(access));
  const targetKey = packKey(pack);
  const isIso = isIso27001Pack(pack);
  const params = useMemo(() => new URLSearchParams(search), [search]);
  const isoRoute = useMemo(() => parseIso27001Route(search), [search]);
  const activeIsoSectionForRead = isIso ? resolveIsoSection(params) : null;
  const packSummary = useMemo(
    () => packs.data?.find((candidate) => packKey(candidate) === targetKey),
    [packs.data, targetKey],
  );
  const fetchIsoReadinessInShell = isIso && Boolean(packSummary?.active) && activeIsoSectionForRead === "requirements";
  const cachedIsoReadiness = useQuery({
    ...iso27001ReadinessQuery(access, isoRoute.engagementId),
    enabled: fetchIsoReadinessInShell,
    meta: fetchIsoReadinessInShell ? { shellBackground: true } : undefined,
  });

  // While ISO 27001 is not active its page says that an earlier Statement of Applicability is still there.
  const readsKeptStatements = isIso && packSummary?.active === false;
  const keptStatements = useQuery({
    ...iso27001SoaListQuery(access, readsKeptStatements),
    meta: readsKeptStatements ? { shellBackground: true } : undefined,
  });

  // Requirements shows its own suggestions; ISO 27001 and GDPR open on an overview, which shows them too.
  const isOnOverview = isIso ? activeIsoSectionForRead === "overview"
    : isGdprPack(pack) && resolveFrameworkTab(pack, params) === "overview";
  const suggested = useControlSuggestions(access, pack, Boolean(packSummary?.active && !packSummary.superseded) && isOnOverview);
  const suggestionsNotice = isOnOverview && packSummary && suggested && suggested.suggestions.length > 0 ? (
    <ControlSuggestionsNotice access={access} pack={pack} name={packListName(packSummary)} found={suggested}
      onDecided={() => {
        if (isIso) void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
        else if (isGdprFramework(pack.framework)) {
          void queryClient.invalidateQueries({ queryKey: gdprKeys.readiness(access, pack.framework), exact: true });
        }
      }} />
  ) : undefined;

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

  useEffect(() => {
    setActivateOpen(false);
  }, [targetKey, packSummary?.active]);

  useRecordTitle(
    packs.data && !packSummary
      ? t("frameworkUnavailable")
      : packSummary && !packSummary.active
        ? packListName(packSummary)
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
      void queryClient.invalidateQueries({ queryKey: packKeys.activation(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: testSelectionKeys.read(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      if (isIso27001Pack(updated)) {
        void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
      }
      if (isGdprPack(updated) && isGdprFramework(updated.framework)) {
        void queryClient.invalidateQueries({ queryKey: gdprKeys.readiness(access, updated.framework), exact: true });
      }
      setActivateOpen(false);
      showToastAfterDialogClose(() => toast.done(t("recordActivated", { value: packListName(updated) })));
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

  // A GDPR page's Requirements tab keeps `tab=requirements` while its tree changes the URL, so clearing a filter
  // stays on Requirements instead of returning to the Overview.
  const handleGdprRequirementsNavigateSearch = useCallback(
    (nextSearch: string, options?: NavigateSearchOptions) => {
      const nextParams = new URLSearchParams(nextSearch);
      const nextPack = parsePackKey(nextParams.get("pack"));
      if (nextPack && isGdprPack(nextPack) && !nextParams.has("tab")) {
        nextParams.set("tab", "requirements");
      }
      onNavigateSearch(`?${nextParams}`, options);
    },
    [onNavigateSearch],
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

  const frameworksBaseBreadcrumbs = useMemo(
    () => [
      { label: t("program") },
      { label: t("frameworks"), href: workspaceHref("frameworks") },
    ],
    [t],
  );

  if (packs.isPending && !packs.data) {
    // An active framework's page has no Properties panel (960); ISO 27001 opens on its overview's count tiles.
    return (
      <PageHostProvider areaBreadcrumbs={frameworksBaseBreadcrumbs}>
        <PageSkeleton
          kind="record"
          label={t("loadingFramework")}
          hasProperties={false}
          isTitleShort
          recordBody={activeIsoSectionForRead === "overview" ? "tiles" : "regions"}
          breadcrumbs={(
            <Breadcrumbs label={t("frameworkNavigation")}>
              <BreadcrumbItem href={workspaceHref("frameworks")}>{t("frameworks")}</BreadcrumbItem>
              <BreadcrumbItem isCurrent>{t("framework")}</BreadcrumbItem>
            </Breadcrumbs>
          )}
        />
      </PageHostProvider>
    );
  }

  if (scopeFailure) {
    return (
      <PageHostProvider areaBreadcrumbs={frameworksBaseBreadcrumbs}>
        <Page
          type="record"
          title={t("frameworkUnavailable")}
          breadcrumbs={(
            <Breadcrumbs label={t("frameworkNavigation")}>
              <BreadcrumbItem href={workspaceHref("frameworks")}>{t("frameworks")}</BreadcrumbItem>
              <BreadcrumbItem isCurrent>{t("frameworkUnavailable")}</BreadcrumbItem>
            </Breadcrumbs>
          )}
        >
          <PageUnavailable />
        </Page>
      </PageHostProvider>
    );
  }

  if (packs.isError && !packs.data) {
    return (
      <PageHostProvider areaBreadcrumbs={frameworksBaseBreadcrumbs}>
        <Page
          type="record"
          title={t("framework")}
          breadcrumbs={(
            <Breadcrumbs label={t("frameworkNavigation")}>
              <BreadcrumbItem href={workspaceHref("frameworks")}>{t("frameworks")}</BreadcrumbItem>
              <BreadcrumbItem isCurrent>{t("framework")}</BreadcrumbItem>
            </Breadcrumbs>
          )}
        >
          <PageFailure
            kind="load"
            title={t("couldNotLoadFrameworks")}
            onRetry={() => void packs.refetch()}
          />
        </Page>
      </PageHostProvider>
    );
  }

  if (!packSummary) {
    return <FrameworkNotFound />;
  }

  // Case A — Pack is INACTIVE: preview its requirements inline with ZERO inner sidebar (critical for ISO/IEC 27001).
  if (!packSummary.active) {
    const keptCount = readsKeptStatements ? keptStatements.data?.length : undefined;
    const keptStatementsText = keptCount ? t("soaVersionsKept", { count: keptCount })
      : readsKeptStatements && keptStatements.isError ? t("soaVersionsNotLoaded") : null;
    const canActivate =
      access.workspaceId !== "demo"
      && meets(access, "program_management:workspace");

    return (
      <PageHostProvider
        areaBreadcrumbs={[
          { label: t("program") },
          { label: t("frameworks"), href: workspaceHref("frameworks") },
          { label: packListName(packSummary) },
        ]}
      >
        <Page
          type="record"
          title={packListName(packSummary)}
          mark={{ kind: "framework", id: packSummary.framework }}
          breadcrumbs={(
            <Breadcrumbs label={t("frameworkNavigation")}>
              <BreadcrumbItem href={workspaceHref("frameworks")}>{t("frameworks")}</BreadcrumbItem>
              <BreadcrumbItem isCurrent>{packListName(packSummary)}</BreadcrumbItem>
            </Breadcrumbs>
          )}
          notice={packs.isError ? (
            <PageFailure
              kind="refresh"
              title={t("couldNotRefreshFrameworks")}
              description={packs.dataUpdatedAt > 0 ? undefined : t("showingTheLastLoadedFrameworkDetails")}
              loadedAt={packs.dataUpdatedAt > 0 ? packs.dataUpdatedAt : undefined}
              isRetrying={packs.isRefetching}
              onRetry={() => void packs.refetch()}
            />
          ) : undefined}
          plainFacts
          leadFacts={[t("status"), t("statementOfApplicability")]}
          facts={(
            <Facts
              placement="page"
              aria-label={t("frameworkSummary")}
              items={[
                { label: t("requirements"), value: <Text hasTabularNumbers>{packSummary.requirementCount}</Text> },
                { label: t("status"), value: <LifecycleText kind="framework" state="not_active" /> },
                ...(keptStatementsText ? [{
                  label: t("statementOfApplicability"),
                  value: <Text hasTabularNumbers>{keptStatementsText}</Text>,
                }] : []),
              ]}
            />
          )}
          primaryAction={canActivate ? (
            <Button
              label={t("activate1Text", { value: packListName(packSummary) })}
              variant="primary"
              isLoading={activateMutation.isPending}
              onClick={() => {
                toast.clearFailures();
                activateMutation.reset();
                setActivateOpen(true);
              }}
            />
          ) : undefined}
          overlays={(
            <OverlayPresence value={activateOpen ? packSummary : null}>
              {(activePack) => (
                <ActivateFrameworksDialog
                  names={[packListName(activePack)]}
                  requirementCount={activePack.requirementCount}
                  isIso={isIso}
                  isBusy={activateMutation.isPending}
                  error={activateMutation.isError && !isScopeFailure(activateMutation.error)
                    ? t("couldNotActivate1NothingWasChanged", { value: packListName(activePack) })
                    : undefined}
                  onConfirm={() => activateMutation.mutate(activePack)}
                  onCancel={() => {
                    setActivateOpen(false);
                    activateMutation.reset();
                  }}
                />
              )}
            </OverlayPresence>
          )}
        >
          <InactivePackPreviewBody
            access={access}
            pack={packSummary}
            includeSummary={false}
            onAccessChange={onAccessChange}
          />
        </Page>
      </PageHostProvider>
    );
  }

  // Case B — ISO/IEC 27001 is ACTIVE: the pack's title over its six ISMS sections and Requirements as link tabs,
  // the row every framework page uses.
  if (isIso) {
    const activeIsoSection = resolveIsoSection(params);
    const activeIsoSectionLabel = ISO_SECTION_LABELS[activeIsoSection];
    const isoReadiness = cachedIsoReadiness.data;
    const isoHasSoa = Boolean(isoReadiness?.soaSummary.latestApproved || isoReadiness?.soaSummary.activeDraft);
    const isoGapsCount = isoReadiness?.gaps.length;
    const showIsoGapsCount = isoGapsCount !== undefined && (isoHasSoa || isoGapsCount > 0);
    const isoTabs = (
      <AreaNav
        label={t("recordSections", { value: packListName(packSummary) })}
        currentId={activeIsoSection}
        items={ISO_FRAMEWORK_SECTIONS.map((section) => ({
          id: section.id,
          label: section.label,
          href: isoSectionHref(section.id),
          endContent: section.id === "gaps" && showIsoGapsCount
            ? <Text type="supporting" hasTabularNumbers>{isoGapsCount}</Text>
            : undefined,
        }))}
      />
    );

    return (
      <ShellActionsContext.Provider value={childShellActions}>
        <PageHostProvider
          fallbackTitle={packListName(packSummary)}
          fallbackMark={{ kind: "framework", id: "iso-iec-27001" }}
          areaBreadcrumbs={[
            { label: t("program") },
            { label: t("frameworks"), href: workspaceHref("frameworks") },
            { label: packListName(packSummary), href: isoSectionHref("overview") },
          ]}
          areaTabs={isoTabs}
        >
          {activeIsoSection === "requirements" ? (
            <GapView
              access={access}
              pack={pack}
              search={search}
              section="requirements"
              sectionTitle={activeIsoSectionLabel}
              packOverviewHref={isoSectionHref("overview")}
              requirement={params.get("requirement")}
              missing={parseMissingPart(params.get("missing"))}
              period={params.get("period")}
              onNavigateSearch={handleIsoGapNavigateSearch}
              onAccessChange={onAccessChange}
              onAddStarter={onAddStarter}
              additions={additions}
            />
          ) : (
            <Iso27001IsmsWorkspace
              access={access}
              search={search}
              pack={packSummary}
              embeddedInFramework
              notice={suggestionsNotice}
              onNavigateSearch={onNavigateSearch}
              onAccessChange={onAccessChange}
            />
          )}
        </PageHostProvider>
      </ShellActionsContext.Provider>
    );
  }

  // Case C — Any other ACTIVE framework: Requirements and Applicability tabs in place, and a GDPR pack's Overview
  // before them.
  const hasRiskAssessment = isHipaaPack(pack) && !isRoleRestricted(access, "hipaa-risk-assessment");
  const activeTab = hasRiskAssessment && params.get("tab") === RISK_ASSESSMENT_TAB
    ? RISK_ASSESSMENT_TAB
    : resolveFrameworkTab(pack, params);
  const viewingStatement = activeTab === "applicability" && params.has("statement");
  const isGdpr = isGdprPack(pack) && isGdprFramework(pack.framework);
  const requirementsHref = isGdpr
    ? workspaceHref("frameworks", { pack: targetKey, tab: "requirements" })
    : packHref(pack);
  const frameworkSections = [
    ...(isGdpr ? [{ id: "overview", label: t("overview"), href: packHref(pack) }] : []),
    { id: "requirements", label: t("requirements"), href: requirementsHref },
    { id: "applicability", label: t("applicabilityStatements"), href: frameworkApplicabilityHref(pack) },
    // The Security Rule's risk analysis (164.308(a)(1)(ii)(A)): its assessments, each opening on its own page.
    ...(hasRiskAssessment
      ? [{ id: RISK_ASSESSMENT_TAB, label: t("riskAssessment"), href: riskAssessmentTabHref(targetKey) }]
      : []),
  ];
  const frameworkTabs = (
    <AreaNav label={t("recordSections", { value: packListName(packSummary) })} currentId={activeTab} items={frameworkSections} />
  );

  return (
    <ShellActionsContext.Provider value={childShellActions}>
      <PageHostProvider
        fallbackTitle={viewingStatement ? undefined : packListName(packSummary)}
        fallbackMark={viewingStatement ? undefined : { kind: "framework", id: packSummary.framework }}
        areaBreadcrumbs={[
          { label: t("program") },
          { label: t("frameworks"), href: workspaceHref("frameworks") },
          { label: packListName(packSummary), href: packHref(pack) },
        ]}
        areaTabs={activeTab === "applicability" ? undefined : frameworkTabs}
      >
        {activeTab === "applicability" ? (
          <FrameworkApplicabilitySection
            access={access}
            pack={packSummary}
            tabs={{ label: t("recordSections", { value: packListName(packSummary) }), items: frameworkSections, currentId: "applicability" }}
            search={search}
            onNavigateSearch={onNavigateSearch}
            onAccessChange={onAccessChange}
          />
        ) : activeTab === RISK_ASSESSMENT_TAB ? (
          <AssessmentsPage access={access} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
        ) : activeTab === "overview" && isGdprFramework(pack.framework) ? (
          <GdprOverview access={access} framework={pack.framework} pack={packSummary} notMetHref={packHref(pack, undefined, "requirements")}
            notice={suggestionsNotice} />
        ) : (
          <GapView
            access={access}
            pack={pack}
            search={search}
            requirement={params.get("requirement")}
            missing={parseMissingPart(params.get("missing"))}
            period={params.get("period")}
            onNavigateSearch={isGdpr ? handleGdprRequirementsNavigateSearch : onNavigateSearch}
            onAccessChange={onAccessChange}
            onAddStarter={onAddStarter}
            additions={additions}
          />
        )}
      </PageHostProvider>
    </ShellActionsContext.Provider>
  );
}
