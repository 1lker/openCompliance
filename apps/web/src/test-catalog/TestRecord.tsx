import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { controlHref } from "../controls/links";
import { evidenceTypeLabel } from "../controls/evidenceType";
import { useRunHref, type RunHrefResolver } from "../audit-engagements/reviewerRunLinks";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { useNarrowViewport } from "../policies/useNarrowViewport";
import { viewForPath } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Fact } from "../ui/Fact";
import { Identifier } from "../ui/Identifier";
import { Mark } from "../ui/marks/Mark";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { views } from "../workspace-nav";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import {
  cadenceText,
  EntryState,
  firstSentence,
  lastCompleteRun,
  reasonText,
  versionLabel,
} from "./display";
import {
  buildTestRecordSearch,
  catalogHref,
  type CatalogFilters,
  type TestTab,
} from "./route";
import type { TestSetting } from "./settings";
import { testMappingsCount } from "./TestPeek";
import { TestSettingsSection } from "./TestSettings";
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

/** Labels sit beside their values on wide screens and above them on narrow ones. */
function labelPosition(narrow: boolean) {
  return { position: narrow ? "top" : "start" } as const;
}

function Conditions({ version, narrow }: { version: TestRuleVersion; narrow: boolean }) {
  return (
    <MetadataList orientation="vertical" label={labelPosition(narrow)}>
      <MetadataListItem label="What it checks">{version.checks}</MetadataListItem>
      {conditionItems(version)}
    </MetadataList>
  );
}

function RunResult({ run }: { run: TestRun }) {
  return (
    <VStack gap={1}>
      <CheckResultBadge result={run.result} />
      {run.result === "insufficient_evidence" && run.coverageReasons.length > 0 && (
        <Text type="supporting" color="secondary">{reasonText(run.coverageReasons)}</Text>
      )}
    </VStack>
  );
}

function runVersion(run: TestRun) {
  return run.versionKnown ? versionLabel(run.ruleVersion) : "Unknown version";
}

/** The run's receipt link: a GitHub run names its pull request, as GitHub does, then its title. */
function RunLink({ run, href, narrow }: { run: TestRun; href?: string; narrow: boolean }) {
  if (run.pullRequest == null) {
    const time = <DateText value={run.checkedAt} withTime />;
    return href ? <Link href={href} hasUnderline>{time}</Link> : <Text type="body">{time}</Text>;
  }
  const pullRequest = `Pull request #${run.pullRequest}`;
  if (narrow) {
    return href ? <Link href={href} hasUnderline>{pullRequest}</Link> : <Text type="body">{pullRequest}</Text>;
  }
  return (
    <VStack gap={1}>
      {href ? <Link href={href} hasUnderline>{pullRequest}</Link> : <Text type="body">{pullRequest}</Text>}
      <Text type="supporting" color="secondary">{run.title} · <DateText value={run.checkedAt} withTime /></Text>
    </VStack>
  );
}

/** Whether the member may open the screen where the test's provider is connected. */
function opensSetup(access: WorkspaceAccess, entry: TestCatalogEntry): boolean {
  const view = viewForPath(providerDisplay[entry.provider].setup.href);
  return access.role === "operator" && view !== undefined && !lacksViewCapability(access, view);
}

/** One empty state for a test without runs: what happens next, and where to act when the member can. */
function NoRuns({ entry, connects }: { entry: TestCatalogEntry; connects: boolean }) {
  if (entry.state === "disabled") {
    const setup = providerDisplay[entry.provider].setup;
    return (
      <EmptyState
        title={`Connect ${providerDisplay[entry.provider].label} to run this test`}
        headingLevel={2}
        isCompact
        description={connects
          ? `Runs appear here once ${providerDisplay[entry.provider].label} is connected and collects its first result.`
          : `Runs appear here once an operator connects ${providerDisplay[entry.provider].label}.`}
        actions={connects ? <Link href={setup.href} hasUnderline>{setup.label}</Link> : undefined}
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
  narrow,
  connects,
  page,
  hasMore,
  loadingPage,
  onPage,
}: {
  entry: TestCatalogEntry;
  runs: TestRun[];
  runHref: RunHrefResolver;
  narrow: boolean;
  connects: boolean;
  page: number;
  hasMore: boolean;
  loadingPage: boolean;
  onPage: (target: number) => void;
}) {
  const checked = (run: TestRun) => (
    <VStack gap={1}>
      <RunLink run={run} href={runHref(run.checkId)} narrow={narrow} />
      {narrow && (
        <Text type="supporting" color="secondary" className="oc-facts-line">
          <Fact><span className="test-catalog-mono">{run.targetName}</span></Fact>
          {run.pullRequest != null && <Fact><DateText value={run.checkedAt} withTime /></Fact>}
          <Fact>{runVersion(run)}</Fact>
        </Text>
      )}
      {narrow && <RunResult run={run} />}
    </VStack>
  );
  return (
    <VStack gap={3}>
      <Table
        aria-label="Runs"
        data={runs}
        idKey="checkId"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="middle"
        emptyState={<NoRuns entry={entry} connects={connects} />}
        columns={narrow ? [{ key: "checkedAt", header: "Run", renderCell: checked }] : [
          { key: "checkedAt", header: "Run", renderCell: checked },
          { key: "target", header: "Scope", renderCell: (run: TestRun) => <Text type="body" className="test-catalog-mono">{run.targetName}</Text> },
          { key: "result", header: "Result", renderCell: (run: TestRun) => <RunResult run={run} /> },
          { key: "version", header: "Version", renderCell: (run: TestRun) => <Text type="body">{runVersion(run)}</Text> },
        ]}
      />
      {(page > 1 || hasMore) && (
        <Pagination
          variant="none"
          label="Run pages"
          page={page}
          hasMore={hasMore}
          isDisabled={loadingPage}
          onChange={onPage}
        />
      )}
    </VStack>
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

function Mappings({ detail, reviewer, adopts }: { detail: TestRuleDetail; reviewer: boolean; adopts: boolean }) {
  const { entry, controls, intendedControls, starterControls, detachedControls } = detail;
  return (
    <VStack gap={5}>
      {!reviewer && (
        <Region
          level={2}
          headingId="test-intended-heading"
          title="Controls that name this test"
          description="Controls set to use this test as their evidence, whether or not it has run."
        >
          <Table
            aria-labelledby="test-intended-heading"
            data={intendedControls}
            idKey="controlId"
            density="compact"
            dividers="rows"
            hasHover
            verticalAlign="middle"
            emptyState={<NoIntendedControls starter={starterControls} detached={detachedControls} adopts={adopts} />}
            columns={[
              {
                key: "title",
                header: "Control",
                renderCell: (control) => (
                  <Link href={controlHref(control.controlId, control.controlRevision)} hasUnderline>{control.title}</Link>
                ),
              },
              { key: "version", header: "Test version", renderCell: (control) => <Text type="body">{versionLabel(control.ruleVersion)}</Text> },
            ]}
          />
        </Region>
      )}
      {!reviewer && (
        <Region
          level={2}
          headingId="test-controls-heading"
          title="Controls that pin this test"
          description="Controls that hold one of this test's results as evidence."
        >
          <Table
            aria-labelledby="test-controls-heading"
            data={controls}
            idKey="controlId"
            density="compact"
            dividers="rows"
            hasHover
            verticalAlign="middle"
            emptyState={(
              <EmptyState
                title="No control pins this test"
                headingLevel={3}
                isCompact
                description="Link a result of this test to a control from the control's evidence."
              />
            )}
            columns={[
              {
                key: "title",
                header: "Control",
                renderCell: (control) => (
                  <Link href={controlHref(control.controlId)} hasUnderline>{control.title}</Link>
                ),
              },
              { key: "revision", header: "Pinned on", renderCell: (control) => <Text type="body">Revision {control.controlRevision}</Text> },
            ]}
          />
        </Region>
      )}
      <Region level={2} headingId="test-requirements-heading" title="Requirements it can support">
        <Table
          aria-labelledby="test-requirements-heading"
          data={entry.requirements.map((requirement) => ({ ...requirement, key: `${requirement.framework}/${requirement.identifier}` }))}
          idKey="key"
          density="compact"
          dividers="rows"
          hasHover
          verticalAlign="middle"
          columns={[
            {
              key: "identifier",
              header: "Requirement",
              renderCell: (requirement) => (
                <VStack gap={1}>
                  <Text type="body" className="test-catalog-mono">{requirement.identifier}</Text>
                  <Mark kind="framework" id={requirement.framework}>
                    <Text type="body" color="secondary">{requirement.frameworkName}</Text>
                  </Mark>
                </VStack>
              ),
            },
            { key: "title", header: "Title", renderCell: (requirement) => <Text type="body">{requirement.title}</Text> },
          ]}
        />
      </Region>
    </VStack>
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
  const read = useCallback((signal: AbortSignal) => readRule(access, ruleId, null, signal), [access, ruleId]);
  const detail = useFrameworkResource<TestRuleDetail>(read, onAccessChange);
  const narrow = useNarrowViewport();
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
    <HStack className="test-catalog-breadcrumbs">
      <Breadcrumbs label="Test navigation">
        <BreadcrumbItem href={backHref}>Tests</BreadcrumbItem>
        <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
      </Breadcrumbs>
    </HStack>
  );

  if (detail.status === "unavailable") {
    return (
      <VStack gap={4} className="test-catalog">
        {crumbs("Test")}
        <EmptyState
          title="Test unavailable"
          description="This test is not in the catalog for your workspace."
          headingLevel={1}
          actions={<Link href={backHref} hasUnderline>Back to tests</Link>}
        />
      </VStack>
    );
  }
  if (!loaded) {
    return (
      <VStack gap={4} className="test-catalog">
        {crumbs("Test")}
        {detail.status === "error" ? (
          <>
            <Heading level={1}>Test</Heading>
            <Banner
              status="error"
              role="alert"
              title="Could not load this test."
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detail.load()} />}
            />
          </>
        ) : <WorkspacePending view="tests" />}
      </VStack>
    );
  }

  const loadedAt = detail.data!.loadedAt;
  const { entry } = loaded;
  const current = entry.versions[0];
  const summary = current ? firstSentence(current.checks) : "";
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

  return (
    <VStack gap={4} className="test-catalog">
      {crumbs(entry.title)}
      <header className="oc-page-header">
        <VStack gap={1} className="oc-page-header-text">
          <HStack gap={3} wrap="wrap" vAlign="center">
            <Mark kind="connector" id={entry.provider} size="lg">
              <Heading level={1} ref={heading} tabIndex={-1}>{entry.title}</Heading>
            </Mark>
            <LifecycleText kind="test" state={entry.state === "disabled" ? "disabled" : "enabled"} />
          </HStack>
          {summary && <Text type="body" color="secondary">{summary}</Text>}
        </VStack>
      </header>
      {detail.status === "error" && (
        <Banner
          status="warning"
          role="alert"
          title="Could not refresh this test."
          description={<>Showing results loaded <CheckTimestamp value={loadedAt.toISOString()} />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void detail.load()} />}
        />
      )}
      <Panel>
        <MetadataList
          orientation={narrow ? "vertical" : "horizontal"}
          columns={narrow ? undefined : "multi"}
          label={narrow ? { position: "top" } : undefined}
        >
          {entry.state === "disabled" ? (
            <MetadataListItem label="Connection">
              <ConnectorHealthText state={entry.connectorHealth} />
            </MetadataListItem>
          ) : (
            <MetadataListItem label="Latest result"><EntryState entry={entry} /></MetadataListItem>
          )}
          <MetadataListItem label="Last complete run">
            {lastComplete ? <DateText value={lastComplete} withTime /> : "No complete run"}
          </MetadataListItem>
          <MetadataListItem label="Source">{providerDisplay[entry.provider].label}</MetadataListItem>
          <MetadataListItem label="Runs">{cadenceText(entry.cadence)}</MetadataListItem>
          <MetadataListItem label="Version">{versionLabel(entry.version)}</MetadataListItem>
        </MetadataList>
      </Panel>
      <VStack gap={3}>
        <TabList value={activeTab} onChange={selectTab} hasDivider aria-label="Test sections">
          <Tab value="runs" label="Runs" endContent={<Text type="supporting" hasTabularNumbers>{runsTabCount}</Text>} />
          <Tab value="details" label="Details" />
          {settings.length > 0 && (
            <Tab value="settings" label="Settings" endContent={<Text type="supporting" hasTabularNumbers>{settings.length}</Text>} />
          )}
          <Tab value="mappings" label="Mappings" endContent={<Text type="supporting" hasTabularNumbers>{mappingsTabCount}</Text>} />
          <Tab value="versions" label="Versions" endContent={<Text type="supporting" hasTabularNumbers>{entry.versions.length}</Text>} />
        </TabList>
        {activeTab === "runs" && (
          <VStack as="section" aria-label="Runs" gap={3}>
            {activePageError && detail.status !== "error" && (
              <Banner
                status="error"
                role="alert"
                title={activePageError.direction === "newer" ? "Could not load newer runs." : "Could not load older runs."}
                endContent={<Button label="Retry" variant="secondary" onClick={() => void goToRunsPage(activePageError.target)} />}
              />
            )}
            <Runs
              entry={entry}
              runs={runs}
              runHref={runHref}
              narrow={narrow}
              connects={opensSetup(access, entry)}
              page={runsPage}
              hasMore={Boolean(runsNextAfter)}
              loadingPage={loadingPage}
              onPage={(target) => void goToRunsPage(target)}
            />
          </VStack>
        )}
        {activeTab === "details" && (
          <VStack as="section" aria-label="Details" gap={4}>
            <MetadataList orientation="vertical" label={labelPosition(narrow)}>
              {current && <MetadataListItem label="What it checks">{current.checks}</MetadataListItem>}
              {current && conditionItems(current)}
              <MetadataListItem label="How to fix a failure">{entry.howToFix}</MetadataListItem>
              <MetadataListItem label="Resource scope">{entry.resourceScope}</MetadataListItem>
              <MetadataListItem label="Provider permissions">
                <VStack gap={1}>
                  {entry.permissions.map((permission) => (
                    <Text key={permission} type="body" className="test-catalog-mono">{permission}</Text>
                  ))}
                </VStack>
              </MetadataListItem>
              <MetadataListItem label="Rule">
                <Identifier value={entry.version} label="rule version" />
              </MetadataListItem>
            </MetadataList>
          </VStack>
        )}
        {activeTab === "settings" && settings.length > 0 && (
          <TestSettingsSection
            access={access}
            ruleId={entry.ruleId}
            settings={settings}
            narrow={narrow}
            onChanged={(next) => setChanged({ loadedAt, settings: next })}
            onAccessChange={onAccessChange}
          />
        )}
        {activeTab === "mappings" && (
          <VStack as="section" aria-label="Mappings" gap={4}>
            <Mappings
              detail={loaded}
              reviewer={reviewer}
              adopts={access.role === "operator" && !lacksViewCapability(access, "frameworks")}
            />
          </VStack>
        )}
        {activeTab === "versions" && (
          <VStack as="section" aria-label="Versions" gap={5}>
            {entry.versions.map((version, index) => (
              <Region
                key={version.version}
                level={2}
                title={`${versionLabel(version.version)}${index === 0 ? " · runs now" : ""}`}
              >
                <Conditions version={version} narrow={narrow} />
              </Region>
            ))}
          </VStack>
        )}
      </VStack>
    </VStack>
  );
}
