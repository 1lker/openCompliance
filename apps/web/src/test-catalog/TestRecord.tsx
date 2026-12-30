import { formatInlineCount } from "../i18n/securityOperations";
import { testTitle } from "../i18n/testTitles";
import { Trans, useTranslation } from "react-i18next";
import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useRunHref, type RunHrefResolver } from "../audit-engagements/reviewerRunLinks";
import { setupGuide } from "../connector-coverage/display";
import { GuideLinks } from "../ui/GuideLinks";
import { providerDisplay } from "../connectors/providerDisplay";
import { evidenceTypeLabel } from "../controls/evidenceType";
import { controlHref } from "../controls/links";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import { peopleJoinsQuery } from "../people-joins/queries";
import { viewForPath } from "../routes/paths";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { WrittenText } from "../ui/WrittenText";
import { Identifier } from "../ui/Identifier";
import {
  DetailRegion,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  RecordText,
  RecordTexts,
  Region,
  RegisterTable,
  RequirementCode,
  TechnicalDetails,
  TightStack,
  ContentStack,
  useTabPanelIds,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { Pager, RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { CHECK_RESULT_FORMS } from "../ui/status/CheckResultBadge";
import { RESULT_TONES } from "../ui/status/resultTones";
import { LifecycleText } from "../ui/status/LifecycleText";
import { views } from "../workspace-nav";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { CheckTimestamp } from "../WorkspaceOverview";
import { sortRequirementsActiveFirst, useActiveFrameworks } from "./activeFrameworks";
import {
  cadenceText,
  firstSentence,
  lastCompleteRun,
  NarrowEntryState,
  restOfChecks,
  resultReason,
  runReason,
  setupActionLabel,
  versionLabel,
  whyItMatters,
  withoutUncountedResults,
  testEntryNotNeeded,
  testEntryResult,
} from "./display";
import { ConnectionFact } from "./ConnectionFact";
import { failureFix } from "./PeekGuidance";
import { hasUnanswerableGap, type Applicability } from "./applicability";
import { CodeChecks } from "./CodeChecks";
import { LeftOutResources } from "./LeftOutResources";
import { MarkNotApplicable, TestApplicability } from "./TestApplicability";
import { TestOutcome, TestTargets } from "./TestOutcome";
import { formatPermission } from "./permissions";
import {
  buildTestRecordSearch,
  catalogHref,
  testRecordHref,
  type CatalogFilters,
  type TestTab,
} from "./route";
import type { TestSetting } from "./settings";
import { testMappingsCount } from "./TestPeek";
import { hasTestOwnership, TestOwnerFact, TestOwnership } from "./TestOwnerFact";
import { changesSettings, TestSettingsSection } from "./TestSettings";
import {
  readRule,
  type TestCatalogEntry,
  type TestDetachedControl,
  type TestOwner,
  type TestRuleDetail,
  type TestRuleVersion,
  type TestRun,
  type TestStarterControl,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

type NavigateSearch = (nextSearch: string, options?: NavigateSearchOptions) => void;

/** Whether the member may open the screen where the test's provider is connected. */
function opensSetup(access: WorkspaceAccess, entry: TestCatalogEntry): boolean {
  const { href } = providerDisplay[entry.provider].setup;
  if (href === null) return false;
  const view = viewForPath(href);
  return access.role === "operator" && view !== undefined && !lacksViewCapability(access, view);
}

/** One empty state for a test without runs: what happens next, and where to act when the member can. */
function NoRuns({
  entry,
  connects,
  screenHref,
  reviewer,
  setupNote,
}: {
  entry: TestCatalogEntry;
  connects: boolean;
  /** The connector's own screen, when the member may open it and the page header does not already link it. */
  screenHref: string | null;
  reviewer: boolean;
  setupNote?: string;
}) {
  const { t } = useTranslation("security-operations");
  if (entry.provider === "people_joins" && (entry.state === "disabled" || entry.state === "never_run")) {
    return (
      <EmptyState
        title={entry.state === "disabled" ? t("tests.rosterRequired") : t("tests.noRuns")}
        headingLevel={2}
        isCompact
        description={setupNote || t("tests.rosterSetup")}
        actions={screenHref
          ? <ActionLink href={screenHref} label={providerDisplay.people_joins.setup.label} />
          : <GuideLinks guide={setupGuide("people_joins")} label={t("tests.setupGuide")} />}
      />
    );
  }
  if (reviewer) {
    return (
      <EmptyState
        title={t("tests.noRunsShared")}
        headingLevel={2}
        isCompact
      />
    );
  }
  if (entry.state === "disabled") {
    return (
      <EmptyState
        title={t("tests.connectToRun", { provider: providerDisplay[entry.provider].label })}
        headingLevel={2}
        isCompact
        description={connects ? undefined : t("tests.waitingForOperator", { provider: providerDisplay[entry.provider].label })}
      />
    );
  }
  return (
    <EmptyState
      title={t("tests.noRuns")}
      headingLevel={2}
      description={t("tests.waitingForSource")}
      isCompact
    />
  );
}

function Runs({
  entry,
  runs,
  runHref,
  connects,
  screenHref,
  reviewer,
  setupNote,
  page,
  hasMore,
  loadingPage,
  onPage,
}: {
  entry: TestCatalogEntry;
  runs: TestRun[];
  runHref: RunHrefResolver;
  connects: boolean;
  screenHref: string | null;
  reviewer: boolean;
  setupNote?: string;
  page: number;
  hasMore: boolean;
  loadingPage: boolean;
  onPage: (target: number) => void;
}) {
  const { t } = useTranslation("security-operations");
  if (runs.length === 0) {
    return <NoRuns entry={entry} connects={connects} screenHref={screenHref} reviewer={reviewer} setupNote={setupNote} />;
  }
  return (
    <>
      <ProofList label={t("tests.runs")}>
        {runs.map((run) => {
          const reason = runReason(run, entry.ruleId);
          // A GitHub run names its pull request, as GitHub does; any other run names its time.
          const isPullRequest = run.pullRequest != null;
          return (
            <ProofRow
              key={run.checkId}
              tone={RESULT_TONES[run.result]}
              title={isPullRequest ? t("tests.pullRequest", { number: run.pullRequest }) : <DateText value={run.checkedAt} withTime />}
              href={runHref(run.checkId)}
              detail={(
                <>
                  <InlineFacts items={[<MachineText key="target" as="span" type="supporting">{run.targetName}</MachineText>]} />
                  {reason && <InlineFacts items={[reason]} />}
                </>
              )}
              state={CHECK_RESULT_FORMS[run.result].label}
              date={isPullRequest ? run.checkedAt : null}
              withTime
            />
          );
        })}
      </ProofList>
      {(page > 1 || hasMore) && (
        <Pager
          label={t("tests.runPages")}
          page={page}
          pageSize={REGISTER_PAGE_SIZE}
          itemCount={runs.length}
          hasMore={hasMore}
          isDisabled={loadingPage}
          onChange={onPage}
        />
      )}
    </>
  );
}

/**
 * One empty state for a test no control names. A starter control adopted and since revised
 * away from the test is named, with a link to it, and is never offered for adoption again.
 */
function NoIntendedControls({ starter, detached, adopts }: {
  starter: TestStarterControl[];
  detached: TestDetachedControl[];
  /** The member may open Frameworks, where starter controls are adopted. */
  adopts: boolean;
}) {
  const { t, i18n } = useTranslation("security-operations");
  const sentences: string[] = [];
  if (detached.length > 0) {
    sentences.push(t("tests.detached", { count: detached.length }));
  }
  if (starter.length > 0) {
    const titles = new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(starter.map((control) => control.title));
    sentences.push(t("tests.adopt", { count: starter.length, titles }));
  }
  if (sentences.length === 0) {
    sentences.push(t("tests.chooseTest", { type: evidenceTypeLabel("continuous_automated") }));
  }
  const actions = detached.length > 0 || (adopts && starter.length > 0) ? (
    <>
      {detached.map((control) => (
        <TextLink key={control.controlId} href={controlHref(control.controlId, control.controlRevision)}>{control.title}</TextLink>
      ))}
      {adopts && starter.length > 0 && <ActionLink href={views.frameworks.href} label={t("tests.openFrameworks")} />}
    </>
  ) : undefined;
  return (
    <EmptyState
      title={t("tests.noControls")}
      headingLevel={3}
      isCompact
      description={sentences.join(" ")}
      actions={actions}
    />
  );
}

type MappedControlRow = {
  controlId: string;
  title: string;
  href: string;
  ruleVersion: string | null;
  pinnedRevision: number | null;
};

/** Combines controls that name this test and controls that pin one of its results into one deduplicated list. */
function mergeMappedControls(detail: TestRuleDetail): MappedControlRow[] {
  const byId = new Map<string, MappedControlRow>();
  for (const control of detail.intendedControls) {
    byId.set(control.controlId, {
      controlId: control.controlId,
      title: control.title,
      href: controlHref(control.controlId, control.controlRevision),
      ruleVersion: control.ruleVersion,
      pinnedRevision: null,
    });
  }
  for (const control of detail.controls) {
    const existing = byId.get(control.controlId);
    if (existing) {
      existing.pinnedRevision = control.controlRevision;
    } else {
      byId.set(control.controlId, {
        controlId: control.controlId,
        title: control.title,
        href: controlHref(control.controlId),
        ruleVersion: null,
        pinnedRevision: control.controlRevision,
      });
    }
  }
  return [...byId.values()];
}

function Mappings({
  detail,
  reviewer,
  adopts,
  activeFrameworks,
}: {
  detail: TestRuleDetail;
  reviewer: boolean;
  adopts: boolean;
  activeFrameworks: ReadonlySet<string> | null;
}) {
  const { t } = useTranslation("security-operations");
  const { t: frameworksT } = useTranslation("controls-frameworks");
  const { entry, starterControls, detachedControls } = detail;
  const mappedControls = mergeMappedControls(detail);
  const requirements = sortRequirementsActiveFirst(entry.requirements, activeFrameworks)
    .map((requirement) => ({ ...requirement, key: `${requirement.framework}/${requirement.identifier}` }));

  // One column: the control, and under it only what is known about how it names this test.
  const controlColumns: TableColumn<MappedControlRow>[] = [{
    key: "title",
    header: t("tests.control"),
    renderCell: (control) => {
      // A reviewer reads both answers: which test version the control names, and whether it pins a revision.
      const named = [
        control.ruleVersion ? versionLabel(control.ruleVersion) : t("tests.unnamedVersion"),
        control.pinnedRevision !== null ? t("tests.pinnedRevision", { revision: formatInlineCount(control.pinnedRevision) }) : t("tests.notPinned"),
      ];
      return (
        <ItemLines
          lead={<Link href={control.href}>{control.title}</Link>}
          supporting={<InlineFacts items={named} />}
        />
      );
    },
  }];

  const requirementNarrowColumns: TableColumn<(typeof requirements)[number]>[] = [{
    key: "identifier",
    header: t("tests.requirement"),
    renderCell: (requirement) => (
      <ItemLines
        lead={<Text>{requirement.title}</Text>}
        supporting={(
          <InlineFacts>
            <InlineFact><RequirementCode>{requirement.identifier}</RequirementCode></InlineFact>
            <InlineFact>
              <Mark kind="framework" id={requirement.framework}>
                <Text as="span" type="supporting" color="secondary">{frameworkGroup(requirement.framework, requirement.frameworkName).name}</Text>
              </Mark>
            </InlineFact>
          </InlineFacts>
        )}
      />
    ),
  }];

  return (
    <>
      {!reviewer && (
        <Region level={2} headingId="test-controls-heading" title={t("common.controls")}>
          <RegisterTable
            kind="records"
            aria-labelledby="test-controls-heading"
            data={mappedControls}
            idKey="controlId"
            emptyState={<NoIntendedControls starter={starterControls} detached={detachedControls} adopts={adopts} />}
            columns={controlColumns}
          />
        </Region>
      )}
      <Region level={2} headingId="test-requirements-heading" title={t("tests.supportedRequirements")}>
        <RegisterTable
          kind="records"
          aria-labelledby="test-requirements-heading"
          verticalAlign="top"
          data={requirements}
          idKey="key"
          emptyState={<EmptyState title={frameworksT("noRequirementsMapped")} headingLevel={3} isCompact />}
          narrowColumns={requirementNarrowColumns}
          columns={[
            {
              key: "identifier",
              header: t("tests.requirement"),
              width: proportional(3, { minWidth: 0 }),
              renderCell: (requirement) => <Text><RequirementCode>{requirement.identifier}</RequirementCode></Text>,
            },
            {
              key: "title",
              header: t("tests.title"),
              width: proportional(5, { minWidth: 0 }),
              renderCell: (requirement) => <Text>{requirement.title}</Text>,
            },
            {
              key: "framework",
              header: t("tests.framework"),
              width: proportional(5, { minWidth: 0 }),
              renderCell: (requirement) => (
                <Mark kind="framework" id={requirement.framework}>
                  <Text color="secondary">{frameworkGroup(requirement.framework, requirement.frameworkName).name}</Text>
                </Mark>
              ),
            },
          ]}
        />
      </Region>
    </>
  );
}

/**
 * The Details tab in three headed regions, read in the order a person needs them: how the result is decided, how to fix
 * a failure, and what the test reads. The provider's own scope strings and the rule's identifier are for whoever grants
 * the access or files a support request, so they sit folded at the end of the last region.
 */
function TestDetails({
  entry,
  current,
  extraChecks,
  setupNote,
}: {
  entry: TestCatalogEntry;
  current: TestRuleVersion;
  extraChecks: string;
  setupNote?: string;
}) {
  const { t } = useTranslation("security-operations");
  const permissions = entry.permissions.map((permission) => formatPermission(permission, entry.provider));
  const scoped = permissions.flatMap(({ label, raw }) => (raw ? [{ label, raw }] : []));
  return (
    <>
      <Region level={2} title={t("tests.howDecided")}>
        <ContentStack>
          {extraChecks && <Text>{extraChecks}</Text>}
          <RecordTexts>
            <RecordText label={t("tests.passesWhen")}>{current.passesWhen}</RecordText>
            <RecordText label={t("tests.failsWhen")}>{current.failsWhen}</RecordText>
            <RecordText label={t("tests.insufficientWhen")}>{current.insufficientWhen}</RecordText>
          </RecordTexts>
        </ContentStack>
      </Region>
      <DetailRegion title={t("tests.howToFix")}>
        <Text>{entry.howToFix}</Text>
        {setupNote && (
          <RecordTexts>
            <RecordText label={t("tests.setup")}>{setupNote}</RecordText>
          </RecordTexts>
        )}
      </DetailRegion>
      <Region level={2} title={t("tests.reads")}>
        <ContentStack>
          <RecordTexts>
            <RecordText label={t("tests.resourceScope")}>{entry.resourceScope}</RecordText>
            <RecordText label={t("tests.permissionsTitle")}>
              {permissions.length === 0 ? (
                <Text color="secondary">{t("tests.noneRequired")}</Text>
              ) : (
                <TightStack>
                  {permissions.map((permission) => <Text key={permission.raw ?? permission.label}>{permission.label}</Text>)}
                </TightStack>
              )}
            </RecordText>
          </RecordTexts>
          <TechnicalDetails
            facts={[
              {
                label: t("tests.providerScopes"),
                value: scoped.length > 0 ? (
                  <TightStack>
                    {scoped.map((permission) => (
                      <ItemLines
                        key={permission.raw}
                        lead={<Text>{permission.label}</Text>}
                        supporting={(
                          <MachineText as="span" type="supporting" color="secondary">
                            <BreakAtSeparators value={permission.raw} />
                          </MachineText>
                        )}
                      />
                    ))}
                  </TightStack>
                ) : null,
              },
              { label: t("common.rule"), value: <Identifier value={entry.version} label={t("tests.ruleVersion")} isWhole /> },
            ]}
          />
        </ContentStack>
      </Region>
    </>
  );
}

type RunsPageState = {
  loadedAt: Date;
  page: number;
  cursors: (string | null)[];
  runs: TestRun[];
  nextAfter: string | null;
};

type RunsPageError = {
  loadedAt: Date;
  target: number;
  direction: "older" | "newer";
};

export default function TestRecord({
  access,
  ruleId,
  tab,
  filters,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  ruleId: string;
  tab: TestTab;
  filters: CatalogFilters;
  onNavigateSearch: NavigateSearch;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("security-operations");
  useOwnPageHeader(true);
  const narrow = useIsNarrow();
  const { tabId, panelId } = useTabPanelIds<TestTab>();
  const activeFrameworks = useActiveFrameworks(access, onAccessChange);
  const read = useCallback((signal: AbortSignal) => readRule(access, ruleId, null, signal), [access, ruleId]);
  const detail = useFrameworkResource<TestRuleDetail>(read, onAccessChange);
  const heading = useRef<HTMLHeadingElement>(null);
  const [runsPageState, setRunsPageState] = useState<RunsPageState | null>(null);
  const [loadingPage, setLoadingPage] = useState(false);
  const [pageError, setPageError] = useState<RunsPageError | null>(null);
  const runsRequestId = useRef(0);
  /** The settings a change returned, until the test is read again. */
  const [changed, setChanged] = useState<{ loadedAt: Date; settings: TestSetting[] } | null>(null);
  /** The decisions a change returned, until the test is read again. */
  const [applicabilityChanged, setApplicabilityChanged] = useState<{ loadedAt: Date; value: Applicability } | null>(null);
  /** The owner a change returned, until the test is read again. */
  const [ownerChanged, setOwnerChanged] = useState<{ loadedAt: Date; owner: TestOwner | null } | null>(null);
  const loaded = detail.data?.value;
  const detailLoadedAt = detail.data?.loadedAt;
  const runHref = useRunHref(
    access,
    onAccessChange,
    Boolean(loaded && (loaded.runs.length > 0 || (runsPageState?.runs.length ?? 0) > 0)),
  );
  const peopleJoinsStatus = useQuery({
    ...peopleJoinsQuery(access),
    enabled: loaded?.entry.provider === "people_joins"
      && access.role === "operator"
      && access.workspaceId !== "demo"
      && !lacksViewCapability(access, "connectors"),
  });
  useRecordTitle(detail.notFound ? t("tests.notFound") : loaded && testTitle(loaded.entry.title));

  useLayoutEffect(() => {
    if (loaded) heading.current?.focus();
  }, [loaded?.entry.ruleId]);

  useEffect(() => {
    runsRequestId.current += 1;
    setLoadingPage(false);
    setPageError(null);
  }, [detailLoadedAt]);

  const backHref = catalogHref(filters);
  const crumbs = (title: string) => (
    <Breadcrumbs label={t("tests.navigation")}>
      <BreadcrumbItem href={backHref}>{t("tests.tests")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.status === "unavailable") {
    return (
      <Page type="record" title={t("tests.test")} breadcrumbs={crumbs(t("tests.test"))}>
        {detail.notFound
          ? <RecordNotFound title={t("tests.notFound")} back={{ href: backHref, label: t("tests.back") }} />
          : <PageUnavailable back={{ href: backHref, label: t("tests.back") }} />}
      </Page>
    );
  }
  if (!loaded) {
    if (detail.status === "error") {
      return (
        <Page type="record" title={t("tests.test")} breadcrumbs={crumbs(t("tests.test"))}>
          <PageFailure
            kind="load"
            title={t("tests.loadTestError")}
            onRetry={() => void detail.load()}
          />
        </Page>
      );
    }
    return <PageSkeleton kind="record" label={t("tests.loadingTest")} hasOutcome={tab === "runs"} plainFacts hasTabs breadcrumbs={crumbs(t("tests.test"))} />;
  }

  const loadedAt = detail.data!.loadedAt;
  const applicability = applicabilityChanged?.loadedAt === loadedAt ? applicabilityChanged.value : loaded.applicability;
  const entry = { ...withoutUncountedResults(loaded.entry), notApplicable: applicability.notApplicable };
  const { current } = entry;
  const why = whyItMatters(current);
  const extraChecks = restOfChecks(current.checks);
  const settings = changed && changed.loadedAt === loadedAt ? changed.settings : loaded.settings;
  const owner = ownerChanged && ownerChanged.loadedAt === loadedAt ? ownerChanged.owner : entry.owner ?? null;
  const activeTab: TestTab = (tab === "settings" && settings.length === 0) ? "runs" : tab;
  const summary = activeTab === "runs" || activeTab === "details" ? firstSentence(current.checks) : undefined;
  // The Details tab gives it with the rest of the test; a failure needs it first.
  const fix = activeTab === "runs" && testEntryResult(entry) === "failed" ? failureFix(entry.howToFix) : undefined;
  const pagedRuns = runsPageState && runsPageState.loadedAt === loadedAt ? runsPageState : null;
  const activePageError = pageError && pageError.loadedAt === loadedAt ? pageError : null;
  const runsPage = pagedRuns?.page ?? 1;
  const runs = pagedRuns?.runs ?? loaded.runs;
  const runsNextAfter = pagedRuns ? pagedRuns.nextAfter : (loaded.nextAfter ?? null);
  const cursors = pagedRuns?.cursors ?? [null];
  const lastComplete = lastCompleteRun(entry.scopes);
  const reviewer = access.role === "reviewer";
  const connects = opensSetup(access, entry);
  const setup = providerDisplay[entry.provider].setup;
  const connectorAction = (entry.state === "disabled" || entry.connectorHealth === "not_configured")
    && connects
    && setup.href !== null
    ? <Button label={setupActionLabel(entry)} variant="primary" href={setup.href} />
    : undefined;

  const runsTabCount = loaded.nextAfter ? t("tests.moreRuns", { number: formatInlineCount(loaded.runs.length) }) : formatInlineCount(loaded.runs.length);
  const mappingsTabCount = testMappingsCount(loaded, reviewer);

  const decided = (value: Applicability) => setApplicabilityChanged({ loadedAt, value });

  const goToRunsPage = async (target: number) => {
    setPageError(null);
    const signal = detail.signal();
    if (!signal || target < 1 || target === runsPage) return;
    const nextCursors = [...cursors];
    let cursor: string | null | undefined;
    if (target === 1) {
      cursor = null;
    } else if (target <= nextCursors.length) {
      cursor = nextCursors[target - 1];
    } else if (target === runsPage + 1 && runsNextAfter) {
      cursor = runsNextAfter;
      nextCursors[target - 1] = cursor;
    } else {
      return;
    }
    const direction: RunsPageError["direction"] = target < runsPage ? "newer" : "older";
    const requestId = ++runsRequestId.current;
    setLoadingPage(true);
    try {
      const result = await readRule(access, ruleId, cursor ?? null, signal);
      if (signal.aborted || runsRequestId.current !== requestId) return;
      setRunsPageState({
        loadedAt,
        page: target,
        cursors: nextCursors.slice(0, target),
        runs: result.runs,
        nextAfter: result.nextAfter ?? null,
      });
    } catch (failure) {
      if (!signal.aborted && runsRequestId.current === requestId && !detail.rejectScope(failure)) {
        setPageError({ loadedAt, target, direction });
      }
    } finally {
      if (!signal.aborted && runsRequestId.current === requestId) setLoadingPage(false);
    }
  };

  const selectTab = (value: string) => {
    const next = value as TestTab;
    onNavigateSearch(buildTestRecordSearch(entry.ruleId, next, filters), { replace: true, settled: true });
  };

  const tabs = (
    <TabList
      role="tablist"
      value={activeTab}
      onChange={selectTab}
      size={narrow ? "sm" : "md"}
      aria-label={t("tests.sections")}
    >
      <Tab
        id={tabId("runs")}
        panelId={panelId("runs")}
        value="runs"
        label={t("tests.runs")}
        endContent={<TabCount value={runsTabCount} />}
      />
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label={t("tests.details")} />
      {settings.length > 0 && (
        <Tab
          id={tabId("settings")}
          panelId={panelId("settings")}
          value="settings"
          label={t("tests.settings")}
          endContent={<TabCount value={settings.length} />}
        />
      )}
      <Tab
        id={tabId("mappings")}
        panelId={panelId("mappings")}
        value="mappings"
        label={t("tests.mappings")}
        endContent={<TabCount value={mappingsTabCount} />}
      />
    </TabList>
  );

  const settingsHref = changesSettings(access) && settings.length > 0
    ? testRecordHref(entry.ruleId, "settings", filters)
    : undefined;

  const showConnection = entry.state === "disabled" && (!reviewer || entry.scopes.length > 0);
  // The first tab opens with the result; the others name it beside the page's other facts, so a failure stays in view.
  const hasNoTarget = entry.scopes.length === 0 || entry.state === "never_run";
  const isCounted = !entry.notApplicable && !testEntryNotNeeded(entry, reviewer);
  // Results or runs are recorded but none counts any more, as when the only account it read is gone.
  const lacksCurrentResult = isCounted && (hasNoTarget
    ? loaded.runs.length > 0 && (reviewer || entry.state !== "disabled")
    : testEntryResult(entry) === null);
  const namesResult = activeTab !== "runs"
    && (entry.notApplicable || lacksCurrentResult || !(hasNoTarget && (reviewer || entry.state === "disabled")));
  const exception = isCounted && testEntryResult(entry) === "failed" ? resultReason(entry) : undefined;
  const facts = (
    <Facts placement="page">
      {namesResult && (
        <MetadataListItem label={t("tests.latestResult")}>
          {lacksCurrentResult ? <Text color="secondary">{t("tests.noCurrentResult")}</Text> : exception ? (
            <TightStack>
              <NarrowEntryState entry={entry} reviewer={reviewer} />
              <Text type="supporting" color="secondary">{exception}</Text>
            </TightStack>
          ) : <NarrowEntryState entry={entry} reviewer={reviewer} />}
        </MetadataListItem>
      )}
      {showConnection && (
        <MetadataListItem label={t("tests.connection")}>
          <ConnectionFact state={entry.connectorHealth} since={loaded.sourceDisconnectedAt} />
        </MetadataListItem>
      )}
      <MetadataListItem label={t("tests.lastCompleteRun")}>
        {lastComplete ? <DateText value={lastComplete} withTime /> : t("tests.noCompleteRun")}
      </MetadataListItem>
      {!reviewer && (
        <MetadataListItem label={t("common.owner")}>
          <TestOwnerFact
            access={access}
            ruleId={entry.ruleId}
            owner={owner}
            onChanged={(next) => setOwnerChanged({ loadedAt, owner: next })}
            onReload={() => void detail.load()}
            onAccessChange={onAccessChange}
          />
        </MetadataListItem>
      )}
      {!reviewer && hasTestOwnership(access, owner, mergeMappedControls(loaded).length > 0) && (
        <MetadataListItem label={t("remediation.ownership")}>
          <TestOwnership
            access={access}
            ruleId={entry.ruleId}
            owner={owner}
            onChanged={(next) => setOwnerChanged({ loadedAt, owner: next })}
            onAccessChange={onAccessChange}
          />
        </MetadataListItem>
      )}
      <MetadataListItem label={t("tests.schedule")}>{cadenceText(entry.cadence, reviewer)}</MetadataListItem>
    </Facts>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(testTitle(entry.title))}
      title={testTitle(entry.title)}
      mark={{ kind: "connector", id: entry.provider }}
      status={reviewer && !showConnection ? undefined : <LifecycleText kind="test" state={entry.state === "disabled" ? "disabled" : "enabled"} />}
      primaryAction={connectorAction}
      headingRef={heading}
      notice={detail.status === "error" ? (
        <PageFailure
          kind="refresh"
          announcement="alert"
          title={t("tests.refreshTestError")}
          description={<Trans ns="security-operations" i18nKey="tests.loadedAt" components={{ date: <CheckTimestamp value={loadedAt.toISOString()} /> }} />}
          onRetry={() => void detail.load()}
        />
      ) : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(activeTab), labelledBy: tabId(activeTab) }}
      facts={facts}
      plainFacts
      leadFacts={[t("tests.latestResult"), t("tests.connection"), t("common.owner"), t("tests.lastCompleteRun")]}
      keepsLeadFacts
    >
      {activeTab === "runs" && (
        <TestOutcome
          access={access}
          entry={entry}
          reviewer={reviewer}
          hasResult={!showConnection || reviewer}
          hasRuns={loaded.runs.length > 0}
          primary={!connectorAction}
          settingsHref={settingsHref}
          mark={!applicability.notApplicable && entry.scopes.some((scope) => hasUnanswerableGap(scope.coverageReasons))
            && entry.scopes.every((scope) => scope.result !== "passed" && scope.result !== "failed")
            ? <MarkNotApplicable access={access} ruleId={entry.ruleId} onChanged={decided} onAccessChange={onAccessChange} /> : undefined}
          fix={connects && setup.href && !connectorAction ? {
            href: setup.href,
            label: entry.provider === "people_joins" ? setup.label : t("tests.openConnector"),
          } : undefined}
        />
      )}
      <TestApplicability access={access} ruleId={entry.ruleId} applicability={applicability} onChanged={decided} onAccessChange={onAccessChange} />
      {(!showConnection || reviewer) && <TestTargets access={access} entry={entry} isUnderOutcome={activeTab === "runs"} />}
      <LeftOutResources resources={loaded.leftOut} access={access} />
      {(fix || summary || why) && (
        <RecordTexts>
          {fix && <RecordText label={t("tests.peekHowToFix")}><WrittenText>{fix}</WrittenText></RecordText>}
          {summary && <RecordText label={t("tests.whatItChecks")}><WrittenText>{summary}</WrittenText></RecordText>}
          {why && <RecordText label={t("tests.peekWhy")}><WrittenText>{why}</WrittenText></RecordText>}
        </RecordTexts>
      )}
      {activeTab === "runs" && <CodeChecks checks={loaded.codeChecks} />}
      {activeTab === "runs" && (
        <Region
          title={t("tests.runs")}
          banner={activePageError && detail.status !== "error" && (
            <PageFailure
              kind="load"
              title={activePageError.direction === "newer" ? t("tests.newerError") : t("tests.olderError")}
              onRetry={() => void goToRunsPage(activePageError.target)}
            />
          )}
        >
          <Runs
            entry={entry}
            runs={runs}
            runHref={runHref}
            connects={connects}
            screenHref={connects && !connectorAction ? setup.href : null}
            reviewer={reviewer}
            setupNote={peopleJoinsStatus.data?.setupNote}
            page={runsPage}
            hasMore={Boolean(runsNextAfter)}
            loadingPage={loadingPage}
            onPage={(target) => void goToRunsPage(target)}
          />
        </Region>
      )}
      {activeTab === "details" && (
        <TestDetails
          entry={entry}
          current={current}
          extraChecks={extraChecks}
          setupNote={entry.provider === "people_joins" ? peopleJoinsStatus.data?.setupNote : undefined}
        />
      )}
      {activeTab === "settings" && settings.length > 0 && (
        <TestSettingsSection
          access={access}
          ruleId={entry.ruleId}
          settings={settings}
          onChanged={(next) => setChanged({ loadedAt, settings: next })}
          onAccessChange={onAccessChange}
        />
      )}
      {activeTab === "mappings" && (
        <Mappings
          detail={loaded}
          reviewer={reviewer}
          adopts={access.role === "operator" && reachesSection(access, "frameworkCounts")}
          activeFrameworks={activeFrameworks}
        />
      )}
    </Page>
  );
}
