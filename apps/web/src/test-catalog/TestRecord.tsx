import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList, TabMenu } from "@astryxdesign/core/TabList";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useRunHref, type RunHrefResolver } from "../audit-engagements/reviewerRunLinks";
import { setupGuideHref } from "../connector-coverage/display";
import { providerDisplay } from "../connectors/providerDisplay";
import { evidenceTypeLabel } from "../controls/evidenceType";
import { controlHref } from "../controls/links";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { peopleJoinsQuery } from "../people-joins/queries";
import { viewForPath } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  TabPanel,
  TightStack,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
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
  featureOffReason,
  firstSentence,
  lastCompleteRun,
  reasonText,
  restOfChecks,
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
import { changesSettings, TestSettingsSection } from "./TestSettings";
import {
  readRule,
  type TestCatalogEntry,
  type TestDetachedControl,
  type TestRuleDetail,
  type TestRuleVersion,
  type TestRun,
  type TestStarterControl,
} from "./transport";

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
  const detail = run.result !== "insufficient_evidence"
    ? undefined
    : run.coverageReasons.length > 0
      ? reasonText(run.coverageReasons, run.unsetSettings, run.overlappingSettings)
      : run.coverage === "complete" && ruleId
        ? featureOffReason(ruleId)
        : undefined;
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

/** The run's receipt link: a GitHub run names its pull request, as GitHub does, then its title. */
function RunLink({ run, href, compact }: { run: TestRun; href?: string; compact: boolean }) {
  if (run.pullRequest == null) {
    const time = <DateText value={run.checkedAt} withTime />;
    return href ? <Link href={href} hasUnderline>{time}</Link> : <Text>{time}</Text>;
  }
  const pullRequest = `Pull request #${run.pullRequest}`;
  if (compact) {
    return href ? <Link href={href} hasUnderline>{pullRequest}</Link> : <Text>{pullRequest}</Text>;
  }
  return (
    <TightStack>
      {href ? <Link href={href} hasUnderline>{pullRequest}</Link> : <Text>{pullRequest}</Text>}
      <Text type="supporting" color="secondary">{run.title} · <DateText value={run.checkedAt} withTime /></Text>
    </TightStack>
  );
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
  reviewer,
  setupNote,
}: {
  entry: TestCatalogEntry;
  connects: boolean;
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
        actions={<Link href={setupGuideHref("people_joins")} isExternalLink hasUnderline>Open setup guide</Link>}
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
  reviewer: boolean;
  setupNote?: string;
  page: number;
  hasMore: boolean;
  loadingPage: boolean;
  onPage: (target: number) => void;
}) {
  const narrowColumns: TableColumn<TestRun>[] = [{
    key: "checkedAt",
    header: "Run",
    renderCell: (run) => (
      <ItemLines
        lead={<RunLink run={run} href={runHref(run.checkId)} compact />}
        supporting={(
          <InlineFacts>
            <InlineFact><MachineText as="span" type="supporting">{run.targetName}</MachineText></InlineFact>
            {run.pullRequest != null && <InlineFact><DateText value={run.checkedAt} withTime /></InlineFact>}
            <InlineFact>{runVersion(run)}</InlineFact>
          </InlineFacts>
        )}
      >
        <RunResult run={run} ruleId={entry.ruleId} />
      </ItemLines>
    ),
  }];
  const columns: TableColumn<TestRun>[] = [
    { key: "checkedAt", header: "Run", renderCell: (run) => <RunLink run={run} href={runHref(run.checkId)} compact={false} /> },
    { key: "target", header: "Scope", renderCell: (run) => <MachineText>{run.targetName}</MachineText> },
    { key: "result", header: "Result", renderCell: (run) => <RunResult run={run} ruleId={entry.ruleId} /> },
    { key: "version", header: "Version", renderCell: (run) => <Text>{runVersion(run)}</Text> },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Runs"
      data={runs}
      idKey="checkId"
      emptyState={<NoRuns entry={entry} connects={connects} reviewer={reviewer} setupNote={setupNote} />}
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={(page > 1 || hasMore) ? (
        <Pagination
          variant="none"
          label="Run pages"
          page={page}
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
        <Link key={control.controlId} href={controlHref(control.controlId, control.controlRevision)} hasUnderline>{control.title}</Link>
      ))}
      {adopts && starter.length > 0 && <Link href={views.frameworks.href} hasUnderline>Open Frameworks</Link>}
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

  const controlNarrowColumns: TableColumn<MappedControlRow>[] = [{
    key: "title",
    header: "Control",
    renderCell: (control) => (
      <ItemLines
        lead={<Link href={control.href} hasUnderline>{control.title}</Link>}
        supporting={(
          <InlineFacts
            items={[
              control.ruleVersion ? versionLabel(control.ruleVersion) : "Not named",
              control.pinnedRevision !== null ? `Pinned on revision ${control.pinnedRevision}` : "Not pinned",
            ]}
          />
        )}
      />
    ),
  }];

  const requirementNarrowColumns: TableColumn<(typeof requirements)[number]>[] = [{
    key: "identifier",
    header: "Requirement",
    renderCell: (requirement) => (
      <ItemLines
        lead={<Text>{requirement.title}</Text>}
        supporting={(
          <InlineFacts>
            <InlineFact><MachineText as="span" type="supporting">{requirement.identifier}</MachineText></InlineFact>
            <InlineFact>
              <Mark kind="framework" id={requirement.framework}>
                <Text as="span" type="supporting" color="secondary">{requirement.frameworkName}</Text>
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
        <Region
          level={2}
          headingId="test-controls-heading"
          title="Controls"
          description="Controls linked to this test or holding one of its results as evidence."
        >
          <RegisterTable
            kind="records"
            aria-labelledby="test-controls-heading"
            data={mappedControls}
            idKey="controlId"
            emptyState={<NoIntendedControls starter={starterControls} detached={detachedControls} adopts={adopts} />}
            narrowColumns={controlNarrowColumns}
            columns={[
              {
                key: "title",
                header: "Control",
                renderCell: (control) => <Link href={control.href} hasUnderline>{control.title}</Link>,
              },
              {
                key: "version",
                header: "Test version",
                renderCell: (control) => control.ruleVersion
                  ? <Text>{versionLabel(control.ruleVersion)}</Text>
                  : <Text color="secondary">Not named</Text>,
              },
              {
                key: "pinned",
                header: "Pinned",
                renderCell: (control) => control.pinnedRevision !== null
                  ? <Text>Revision {control.pinnedRevision}</Text>
                  : <Text color="secondary">Not pinned</Text>,
              },
            ]}
          />
        </Region>
      )}
      <Region level={2} headingId="test-requirements-heading" title="Requirements it can support">
        <RegisterTable
          kind="records"
          aria-labelledby="test-requirements-heading"
          data={requirements}
          idKey="key"
          narrowColumns={requirementNarrowColumns}
          columns={[
            {
              key: "identifier",
              header: "Requirement",
              renderCell: (requirement) => (
                <TightStack>
                  <MachineText>{requirement.identifier}</MachineText>
                  <Mark kind="framework" id={requirement.framework}>
                    <Text color="secondary">{requirement.frameworkName}</Text>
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
  useRecordTitle(loaded?.entry.title);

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
        <EmptyState
          title="Test unavailable"
          description="This test is not in the catalog for your workspace."
          headingLevel={2}
          actions={<Link href={backHref} hasUnderline>Back to tests</Link>}
        />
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
  const activeTab: TestTab = tab === "settings" && settings.length === 0 ? "runs" : tab;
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
    ? <Button label={setup.label} variant="primary" href={setup.href} />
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
      value={activeTab}
      onChange={selectTab}
      size={narrow ? "sm" : "md"}
      aria-label="Test sections"
    >
      <Tab
        value="runs"
        label="Runs"
        endContent={!narrow ? <Text type="supporting" hasTabularNumbers>{runsTabCount}</Text> : undefined}
      />
      <Tab value="details" label="Details" />
      {settings.length > 0 && (
        <Tab
          value="settings"
          label="Settings"
          endContent={!narrow ? <Text type="supporting" hasTabularNumbers>{settings.length}</Text> : undefined}
        />
      )}
      {narrow && settings.length > 0 ? (
        <TabMenu
          label="More"
          options={[
            { value: "mappings", label: "Mappings" },
            { value: "versions", label: "Versions" },
          ]}
        />
      ) : (
        <>
          <Tab
            value="mappings"
            label="Mappings"
            endContent={!narrow ? <Text type="supporting" hasTabularNumbers>{mappingsTabCount}</Text> : undefined}
          />
          <Tab
            value="versions"
            label="Versions"
            endContent={!narrow ? <Text type="supporting" hasTabularNumbers>{entry.versions.length}</Text> : undefined}
          />
        </>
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
        <ContentStack as="section" aria-label="Details">
          <Facts placement="stack">
            {extraChecks && <MetadataListItem label="Additional detail">{extraChecks}</MetadataListItem>}
            {current && conditionItems(current)}
            <MetadataListItem label="How to fix a failure">{entry.howToFix}</MetadataListItem>
            {entry.provider === "people_joins" && peopleJoinsStatus.data?.setupNote && (
              <MetadataListItem label="Setup">{peopleJoinsStatus.data.setupNote}</MetadataListItem>
            )}
            <MetadataListItem label="Resource scope">{entry.resourceScope}</MetadataListItem>
            <MetadataListItem label="Provider permissions">
              {entry.permissions.length === 0 ? (
                <Text color="secondary">None required</Text>
              ) : (
                <TightStack>
                  {entry.permissions.map((permission) => {
                    const formatted = formatPermission(permission, entry.provider);
                    return (
                      <ItemLines
                        key={permission}
                        lead={<Text>{formatted.label}</Text>}
                        supporting={formatted.raw ? (
                          <MachineText as="span" type="supporting" color="secondary">
                            <BreakAtSeparators value={formatted.raw} />
                          </MachineText>
                        ) : undefined}
                      />
                    );
                  })}
                </TightStack>
              )}
            </MetadataListItem>
            <MetadataListItem label="Rule">
              <Identifier value={entry.version} label="rule version" isWhole />
            </MetadataListItem>
          </Facts>
        </ContentStack>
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
        <TabPanel aria-label="Mappings">
          <Mappings
            detail={loaded}
            reviewer={reviewer}
            adopts={access.role === "operator" && !lacksViewCapability(access, "frameworks")}
            activeFrameworks={activeFrameworks}
          />
        </TabPanel>
      )}
      {activeTab === "versions" && (
        <TabPanel aria-label="Versions">
          {entry.versions.map((version, index) => (
            <Region
              key={version.version}
              level={2}
              title={`${versionLabel(version.version)}${index === 0 ? " · runs now" : ""}`}
            >
              <Conditions version={version} />
            </Region>
          ))}
        </TabPanel>
      )}
    </Page>
  );
}
