import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useRunHref, type RunHrefResolver } from "../audit-engagements/reviewerRunLinks";
import { useOpenThreadCounts } from "../comments/queries";
import RecordComments from "../comments/RecordComments";
import { setupGuideHref } from "../connector-coverage/display";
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
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  DetailRegion,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  RequirementCode,
  TechnicalDetails,
  TightStack,
  useTabPanelIds,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { Pager, RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { views } from "../workspace-nav";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { CheckTimestamp } from "../WorkspaceOverview";
import { sortRequirementsActiveFirst, useActiveFrameworks } from "./activeFrameworks";
import {
  cadenceText,
  EntryState,
  firstSentence,
  lastCompleteRun,
  restOfChecks,
  runInsufficientReason,
  setupActionLabel,
  versionLabel,
} from "./display";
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
import { TestOwnerFact } from "./TestOwnerFact";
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

function conditionItems(version: TestRuleVersion) {
  return [
    <MetadataListItem key="passes" label="Passes when">{version.passesWhen}</MetadataListItem>,
    <MetadataListItem key="fails" label="Fails when">{version.failsWhen}</MetadataListItem>,
    <MetadataListItem key="insufficient" label="Insufficient evidence when">{version.insufficientWhen}</MetadataListItem>,
  ];
}

function Conditions({ version }: { version: TestRuleVersion }) {
  return (
    <Facts placement="stack">
      <MetadataListItem label="What it checks">{version.checks}</MetadataListItem>
      {conditionItems(version)}
    </Facts>
  );
}

function RunResult({ run, ruleId }: { run: TestRun; ruleId?: string }) {
  const detail = runInsufficientReason(run, ruleId);
  return (
    <TightStack>
      <CheckResultBadge result={run.result} />
      {detail && <Text color="secondary">{detail}</Text>}
    </TightStack>
  );
}

function runVersion(run: TestRun) {
  return run.versionKnown ? versionLabel(run.ruleVersion) : "Unknown version";
}

/** The run's receipt link: a GitHub run names its pull request, as GitHub does; any other run names its time. */
function RunLink({ run, href }: { run: TestRun; href?: string }) {
  if (run.pullRequest == null) {
    const time = <DateText value={run.checkedAt} withTime />;
    return href ? <Link href={href}>{time}</Link> : <Text>{time}</Text>;
  }
  const pullRequest = `Pull request #${run.pullRequest}`;
  return href ? <Link href={href}>{pullRequest}</Link> : <Text>{pullRequest}</Text>;
}

const PEOPLE_JOINS_SETUP_FALLBACK = "Connect an HR system on Connectors, upload screening or training records, and run the people-joins checks.";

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
  if (entry.provider === "people_joins" && (entry.state === "disabled" || entry.state === "never_run")) {
    return (
      <EmptyState
        title={entry.state === "disabled" ? "Add an HR roster and import records to run this test" : "No runs yet"}
        headingLevel={2}
        isCompact
        description={setupNote || PEOPLE_JOINS_SETUP_FALLBACK}
        actions={screenHref
          ? <ActionLink href={screenHref} label={providerDisplay.people_joins.setup.label} />
          : <ActionLink href={setupGuideHref("people_joins")} label="Open setup guide" isExternal />}
      />
    );
  }
  if (reviewer) {
    return (
      <EmptyState
        title="No shared runs"
        headingLevel={2}
        description="No runs of this test are included in your audit engagement."
        isCompact
      />
    );
  }
  if (entry.state === "disabled") {
    return (
      <EmptyState
        title={`Connect ${providerDisplay[entry.provider].label} to run this test`}
        headingLevel={2}
        isCompact
        description={connects
          ? `Runs appear here once ${providerDisplay[entry.provider].label} is connected and collects its first result.`
          : `Runs appear here once an operator connects ${providerDisplay[entry.provider].label}.`}
      />
    );
  }
  return (
    <EmptyState
      title="No runs yet"
      headingLevel={2}
      description="Runs appear here after the source collects its first result."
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
  // A pull-request run's check title ("Change approval #712") only repeats the test and the pull request, so the
  // meta line leaves it out.
  const runCell = (run: TestRun, result?: ReactNode) => (
    <ItemLines
      lead={<RunLink run={run} href={runHref(run.checkId)} />}
      supporting={(
        <InlineFacts>
          <InlineFact><MachineText as="span" type="supporting">{run.targetName}</MachineText></InlineFact>
          {run.pullRequest != null && <InlineFact><DateText value={run.checkedAt} withTime /></InlineFact>}
          <InlineFact>{runVersion(run)}</InlineFact>
        </InlineFacts>
      )}
    >
      {result}
    </ItemLines>
  );
  const narrowColumns: TableColumn<TestRun>[] = [{
    key: "checkedAt",
    header: "Run",
    renderCell: (run) => runCell(run, <RunResult run={run} ruleId={entry.ruleId} />),
  }];
  const columns: TableColumn<TestRun>[] = [
    { key: "checkedAt", header: "Run", width: proportional(3, { minWidth: 0 }), renderCell: (run) => runCell(run) },
    { key: "result", header: "Result", width: proportional(1, { minWidth: 0 }), renderCell: (run) => <RunResult run={run} ruleId={entry.ruleId} /> },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Runs"
      verticalAlign="top"
      data={runs}
      idKey="checkId"
      emptyState={<NoRuns entry={entry} connects={connects} screenHref={screenHref} reviewer={reviewer} setupNote={setupNote} />}
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={(page > 1 || hasMore) ? (
        <Pager
          label="Run pages"
          page={page}
          pageSize={REGISTER_PAGE_SIZE}
          itemCount={runs.length}
          hasMore={hasMore}
          isDisabled={loadingPage}
          onChange={onPage}
        />
      ) : undefined}
    />
  );
}

const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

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
  const sentences: string[] = [];
  if (detached.length > 0) {
    sentences.push(detached.length === 1
      ? "The control adopted from the starter library no longer names this test. Choose this test on it to name it again."
      : "The controls adopted from the starter library no longer name this test. Choose this test on each to name it again.");
  }
  if (starter.length > 0) {
    const titles = listFormat.format(starter.map((control) => control.title));
    sentences.push(`Adopt the starter ${starter.length === 1 ? "control" : "controls"} ${titles} on Frameworks to name this test.`);
  }
  if (sentences.length === 0) {
    sentences.push(`Set a control's evidence type to ${evidenceTypeLabel("continuous_automated")} and choose this test.`);
  }
  const actions = detached.length > 0 || (adopts && starter.length > 0) ? (
    <>
      {detached.map((control) => (
        <TextLink key={control.controlId} href={controlHref(control.controlId, control.controlRevision)}>{control.title}</TextLink>
      ))}
      {adopts && starter.length > 0 && <ActionLink href={views.frameworks.href} label="Open Frameworks" />}
    </>
  ) : undefined;
  return (
    <EmptyState
      title="No control names this test"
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
  const { entry, starterControls, detachedControls } = detail;
  const mappedControls = mergeMappedControls(detail);
  const requirements = sortRequirementsActiveFirst(entry.requirements, activeFrameworks)
    .map((requirement) => ({ ...requirement, key: `${requirement.framework}/${requirement.identifier}` }));

  // One column: the control, and under it only what is known about how it names this test.
  const controlColumns: TableColumn<MappedControlRow>[] = [{
    key: "title",
    header: "Control",
    renderCell: (control) => {
      // A reviewer reads both answers: which test version the control names, and whether it pins a revision.
      const named = [
        control.ruleVersion ? versionLabel(control.ruleVersion) : "Test version not named",
        control.pinnedRevision !== null ? `Pinned on revision ${control.pinnedRevision}` : "Not pinned",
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
    header: "Requirement",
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
        <Region level={2} headingId="test-controls-heading" title="Controls">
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
      <Region level={2} headingId="test-requirements-heading" title="Requirements it can support">
        <RegisterTable
          kind="records"
          aria-labelledby="test-requirements-heading"
          verticalAlign="top"
          data={requirements}
          idKey="key"
          narrowColumns={requirementNarrowColumns}
          columns={[
            {
              key: "identifier",
              header: "Requirement",
              renderCell: (requirement) => (
                <TightStack>
                  <Text><RequirementCode>{requirement.identifier}</RequirementCode></Text>
                  <Mark kind="framework" id={requirement.framework}>
                    <Text color="secondary">{frameworkGroup(requirement.framework, requirement.frameworkName).name}</Text>
                  </Mark>
                </TightStack>
              ),
            },
            { key: "title", header: "Title", renderCell: (requirement) => <Text>{requirement.title}</Text> },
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
  current: TestRuleVersion | undefined;
  extraChecks: string;
  setupNote?: string;
}) {
  const permissions = entry.permissions.map((permission) => formatPermission(permission, entry.provider));
  const scoped = permissions.flatMap(({ label, raw }) => (raw ? [{ label, raw }] : []));
  return (
    <>
      <DetailRegion title="How the result is decided">
        {extraChecks && <Text>{extraChecks}</Text>}
        {current && <Facts placement="stack">{conditionItems(current)}</Facts>}
      </DetailRegion>
      <DetailRegion title="How to fix a failure">
        <Text>{entry.howToFix}</Text>
        {setupNote && (
          <Facts placement="stack">
            <MetadataListItem label="Setup">{setupNote}</MetadataListItem>
          </Facts>
        )}
      </DetailRegion>
      <DetailRegion title="What it reads">
        <Facts placement="stack">
          <MetadataListItem label="Resource scope">{entry.resourceScope}</MetadataListItem>
          <MetadataListItem label="Provider permissions">
            {permissions.length === 0 ? (
              <Text color="secondary">None required</Text>
            ) : (
              <TightStack>
                {permissions.map((permission) => <Text key={permission.raw ?? permission.label}>{permission.label}</Text>)}
              </TightStack>
            )}
          </MetadataListItem>
        </Facts>
        <TechnicalDetails
          facts={[
            {
              label: "Provider scopes",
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
            { label: "Rule", value: <Identifier value={entry.version} label="rule version" isWhole /> },
          ]}
        />
      </DetailRegion>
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
  // A test's comments cover the whole rule; a reviewer reads its results one shared result at a time, not its comments.
  const readsComments = access.role !== "reviewer";
  const openThreads = useOpenThreadCounts(access, "test", readsComments).data?.get(ruleId) ?? 0;
  useRecordTitle(detail.notFound ? "Test not found" : loaded?.entry.title);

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
    <Breadcrumbs label="Test navigation">
      <BreadcrumbItem href={backHref}>Tests</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.status === "unavailable") {
    return (
      <Page type="record" title="Test" breadcrumbs={crumbs("Test")}>
        {detail.notFound
          ? <RecordNotFound title="Test not found" back={{ href: backHref, label: "Back to tests" }} />
          : <PageUnavailable back={{ href: backHref, label: "Back to tests" }} />}
      </Page>
    );
  }
  if (!loaded) {
    if (detail.status === "error") {
      return (
        <Page type="record" title="Test" breadcrumbs={crumbs("Test")}>
          <PageFailure
            kind="load"
            title="Could not load this test."
            onRetry={() => void detail.load()}
          />
        </Page>
      );
    }
    return <PageSkeleton kind="record" label="Loading test" hideHeader />;
  }

  const loadedAt = detail.data!.loadedAt;
  const { entry } = loaded;
  const current = entry.versions[0];
  const summary = current ? firstSentence(current.checks) : "";
  const extraChecks = current ? restOfChecks(current.checks) : "";
  const settings = changed && changed.loadedAt === loadedAt ? changed.settings : loaded.settings;
  const owner = ownerChanged && ownerChanged.loadedAt === loadedAt ? ownerChanged.owner : entry.owner ?? null;
  const activeTab: TestTab = (tab === "settings" && settings.length === 0) || (tab === "comments" && !readsComments) ? "runs" : tab;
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

  const runsTabCount = loaded.nextAfter ? `${loaded.runs.length}+` : String(loaded.runs.length);
  const mappingsTabCount = testMappingsCount(loaded, reviewer);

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
      aria-label="Test sections"
    >
      <Tab
        id={tabId("runs")}
        panelId={panelId("runs")}
        value="runs"
        label="Runs"
        endContent={!narrow ? <Text type="supporting" hasTabularNumbers>{runsTabCount}</Text> : undefined}
      />
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label="Details" />
      {settings.length > 0 && (
        <Tab
          id={tabId("settings")}
          panelId={panelId("settings")}
          value="settings"
          label="Settings"
          endContent={!narrow ? <Text type="supporting" hasTabularNumbers>{settings.length}</Text> : undefined}
        />
      )}
      <Tab
        id={tabId("mappings")}
        panelId={panelId("mappings")}
        value="mappings"
        label="Mappings"
        endContent={!narrow ? <Text type="supporting" hasTabularNumbers>{mappingsTabCount}</Text> : undefined}
      />
      <Tab
        id={tabId("versions")}
        panelId={panelId("versions")}
        value="versions"
        label="Versions"
        endContent={!narrow ? <Text type="supporting" hasTabularNumbers>{entry.versions.length}</Text> : undefined}
      />
      {readsComments && (
        <Tab
          id={tabId("comments")}
          panelId={panelId("comments")}
          value="comments"
          label="Comments"
          endContent={!narrow && openThreads > 0 ? <Text type="supporting" hasTabularNumbers>{openThreads}</Text> : undefined}
        />
      )}
    </TabList>
  );

  const settingsHref = activeTab !== "settings" && changesSettings(access) && settings.length > 0
    ? testRecordHref(entry.ruleId, "settings", filters)
    : undefined;

  const facts = (
    <Facts placement="page">
      {!reviewer && entry.state === "disabled" ? (
        <MetadataListItem label="Connection">
          <ConnectorHealthText state={entry.connectorHealth} />
        </MetadataListItem>
      ) : (
        <MetadataListItem label="Latest result">
          <EntryState entry={entry} settingsHref={settingsHref} reviewer={reviewer} />
        </MetadataListItem>
      )}
      <MetadataListItem label="Last complete run">
        {lastComplete ? <DateText value={lastComplete} withTime /> : "No complete run"}
      </MetadataListItem>
      {!reviewer && (
        <MetadataListItem label="Owner">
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
      <MetadataListItem label="Source">{providerDisplay[entry.provider].label}</MetadataListItem>
      <MetadataListItem label="Runs">{cadenceText(entry.cadence, reviewer)}</MetadataListItem>
      <MetadataListItem label="Version">{versionLabel(entry.version)}</MetadataListItem>
    </Facts>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(entry.title)}
      title={entry.title}
      mark={{ kind: "connector", id: entry.provider }}
      status={reviewer ? undefined : <LifecycleText kind="test" state={entry.state === "disabled" ? "disabled" : "enabled"} />}
      description={summary || undefined}
      primaryAction={connectorAction}
      headingRef={heading}
      notice={detail.status === "error" ? (
        <PageFailure
          kind="refresh"
          announcement="alert"
          title="Could not refresh this test."
          description={<>Showing results loaded <CheckTimestamp value={loadedAt.toISOString()} />.</>}
          onRetry={() => void detail.load()}
        />
      ) : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(activeTab), labelledBy: tabId(activeTab) }}
      facts={facts}
    >
      {activeTab === "runs" && (
        <ContentStack as="section" aria-label="Runs">
          {activePageError && detail.status !== "error" && (
            <PageFailure
              kind="load"
              title={activePageError.direction === "newer" ? "Could not load newer runs." : "Could not load older runs."}
              onRetry={() => void goToRunsPage(activePageError.target)}
            />
          )}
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
        </ContentStack>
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
          adopts={access.role === "operator" && !lacksViewCapability(access, "frameworks")}
          activeFrameworks={activeFrameworks}
        />
      )}
      {activeTab === "comments" && (
        <RecordComments
          key={`comments:${entry.ruleId}`}
          access={access}
          kind="test"
          recordId={entry.ruleId}
          onAccessError={(failure) => onAccessChange(failure instanceof ApiError ? failure : undefined)}
        />
      )}
      {activeTab === "versions" && entry.versions.map((version, index) => (
        <Region
          key={version.version}
          level={2}
          title={`${versionLabel(version.version)}${index === 0 ? " · runs now" : ""}`}
        >
          <Conditions version={version} />
        </Region>
      ))}
    </Page>
  );
}
