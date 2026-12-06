import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { evidenceTypeLabel } from "../controls/evidenceType";
import { useFrameworkResource, useIsNarrow } from "../framework-packs/useFrameworkPacks";
import { useRunHref, type RunHrefResolver } from "../audit-engagements/reviewerRunLinks";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { Mark } from "../ui/marks/Mark";
import { views } from "../workspace-nav";
import { cadenceText, EntryState, lastCompleteRun, reasonText, testHref, versionLabel } from "./display";
import { readRule, type TestCatalogEntry, type TestDetachedControl, type TestRuleDetail, type TestRuleVersion, type TestRun, type TestStarterControl } from "./transport";
import { viewForPath } from "../routes/paths";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { useRecordTitle } from "../ui/documentTitle";
import type { TestSetting } from "./settings";
import { TestSettingsSection } from "./TestSettings";
import { controlHref } from "../controls/links";

type Section = "runs" | "details" | "settings" | "mappings" | "versions";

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
function RunLink({ run, href }: { run: TestRun; href?: string }) {
  if (run.pullRequest == null) {
    const time = <DateText value={run.checkedAt} withTime />;
    return href ? <Link href={href} hasUnderline>{time}</Link> : <Text type="body">{time}</Text>;
  }
  const pullRequest = `Pull request #${run.pullRequest}`;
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
      <EmptyState title={`Connect ${providerDisplay[entry.provider].label} to run this test`} isCompact
        description={connects
          ? `Runs appear here once ${providerDisplay[entry.provider].label} is connected and collects its first result.`
          : `Runs appear here once an operator connects ${providerDisplay[entry.provider].label}.`}
        actions={connects ? <Link href={setup.href} hasUnderline>{setup.label}</Link> : undefined} />
    );
  }
  return <EmptyState title="No runs yet" description="Runs appear here after the source collects its first result." isCompact />;
}

function Runs({ entry, runs, runHref, narrow, connects, more, loadingMore, onMore }: {
  entry: TestCatalogEntry;
  runs: TestRun[];
  runHref: RunHrefResolver;
  narrow: boolean;
  connects: boolean;
  more: boolean;
  loadingMore: boolean;
  onMore: () => void;
}) {
  const checked = (run: TestRun) => (
    <VStack gap={1}>
      <RunLink run={run} href={runHref(run.checkId)} />
      {narrow && <Text type="supporting" color="secondary">{run.targetName} · {runVersion(run)}</Text>}
      {narrow && <RunResult run={run} />}
    </VStack>
  );
  return (
    <VStack gap={3}>
      <Table
        data={runs}
        idKey="checkId"
        emptyState={<NoRuns entry={entry} connects={connects} />}
        columns={narrow ? [{ key: "checkedAt", header: "Run", renderCell: checked }] : [
          { key: "checkedAt", header: "Run", renderCell: checked },
          { key: "target", header: "Scope", renderCell: (run: TestRun) => <Text type="body" className="test-catalog-mono">{run.targetName}</Text> },
          { key: "result", header: "Result", renderCell: (run: TestRun) => <RunResult run={run} /> },
          { key: "version", header: "Version", renderCell: (run: TestRun) => <Text type="body">{runVersion(run)}</Text> },
        ]}
      />
      {more && <HStack><Button label="Show older runs" variant="secondary" isLoading={loadingMore} onClick={onMore} /></HStack>}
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
  return <EmptyState title="No control names this test" isCompact description={sentences.join(" ")} actions={actions} />;
}

function Mappings({ detail, reviewer, adopts }: { detail: TestRuleDetail; reviewer: boolean; adopts: boolean }) {
  const { entry, controls, intendedControls, starterControls, detachedControls } = detail;
  return (
    <VStack gap={5}>
      {!reviewer && (
        <VStack as="section" gap={2} aria-labelledby="test-intended-heading">
          <VStack gap={1}>
            <Heading level={3} id="test-intended-heading">Controls that name this test</Heading>
            <Text type="supporting" color="secondary">Controls set to use this test as their evidence, whether or not it has run.</Text>
          </VStack>
          <Table
            data={intendedControls}
            idKey="controlId"
            emptyState={<NoIntendedControls starter={starterControls} detached={detachedControls} adopts={adopts} />}
            columns={[
              {
                key: "title", header: "Control",
                renderCell: (control) => (
                  <Link href={controlHref(control.controlId, control.controlRevision)} hasUnderline>{control.title}</Link>
                ),
              },
              { key: "version", header: "Test version", renderCell: (control) => <Text type="body">{versionLabel(control.ruleVersion)}</Text> },
            ]}
          />
        </VStack>
      )}
      {!reviewer && (
        <VStack as="section" gap={2} aria-labelledby="test-controls-heading">
          <VStack gap={1}>
            <Heading level={3} id="test-controls-heading">Controls that pin this test</Heading>
            <Text type="supporting" color="secondary">Controls that hold one of this test's results as evidence.</Text>
          </VStack>
          <Table
            data={controls}
            idKey="controlId"
            emptyState={<EmptyState title="No control pins this test" isCompact
              description="Link a result of this test to a control from the control's evidence." />}
            columns={[
              {
                key: "title", header: "Control",
                renderCell: (control) => (
                  <Link href={controlHref(control.controlId)} hasUnderline>{control.title}</Link>
                ),
              },
              { key: "revision", header: "Pinned on", renderCell: (control) => <Text type="body">Revision {control.controlRevision}</Text> },
            ]}
          />
        </VStack>
      )}
      <VStack as="section" gap={2} aria-labelledby="test-requirements-heading">
        <Heading level={3} id="test-requirements-heading">Requirements it can support</Heading>
        <Table
          data={entry.requirements.map((requirement) => ({ ...requirement, key: `${requirement.framework}/${requirement.identifier}` }))}
          idKey="key"
          columns={[
            {
              key: "identifier", header: "Requirement",
              renderCell: (requirement) => (
                <VStack gap={1}>
                  <Text type="body" className="test-catalog-mono">{requirement.identifier}</Text>
                  <Mark kind="framework" id={requirement.framework}><Text type="body" color="secondary">{requirement.frameworkName}</Text></Mark>
                </VStack>
              ),
            },
            { key: "title", header: "Title", renderCell: (requirement) => <Text type="body">{requirement.title}</Text> },
          ]}
        />
      </VStack>
    </VStack>
  );
}

export default function TestRecord({ access, ruleId, onAccessChange }: {
  access: WorkspaceAccess;
  ruleId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const read = useCallback((signal: AbortSignal) => readRule(access, ruleId, null, signal), [access, ruleId]);
  const detail = useFrameworkResource<TestRuleDetail>(read, onAccessChange);
  const narrow = useIsNarrow();
  const heading = useRef<HTMLHeadingElement>(null);
  const [section, setSection] = useState<Section>("runs");
  const [older, setOlder] = useState<{ runs: TestRun[]; nextAfter?: string | null }>({ runs: [] });
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState(false);
  /** The settings a change returned, until the test is read again. */
  const [changed, setChanged] = useState<{ loadedAt: Date; settings: TestSetting[] } | null>(null);
  const loaded = detail.data?.value;
  const runHref = useRunHref(access, onAccessChange, Boolean(loaded && (loaded.runs.length > 0 || older.runs.length > 0)));
  useRecordTitle(loaded?.entry.title);

  useLayoutEffect(() => {
    if (loaded) heading.current?.focus();
  }, [loaded?.entry.ruleId]);

  const crumbs = (title: string) => (
    <Breadcrumbs label="Test navigation">
      <BreadcrumbItem href={testHref()}>Tests</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.status === "unavailable") {
    return (
      <VStack gap={4} className="test-catalog">
        {crumbs("Test")}
        <EmptyState title="Test unavailable" description="This test is not in the catalog for your workspace." headingLevel={2}
          actions={<Link href={testHref()} hasUnderline>Back to tests</Link>} />
      </VStack>
    );
  }
  if (!loaded) {
    return (
      <VStack gap={4} className="test-catalog">
        {crumbs("Test")}
        {detail.status === "error" ? (
          <Banner status="error" role="alert" title="Could not load this test."
            endContent={<Button label="Retry" variant="secondary" onClick={() => void detail.load()} />} />
        ) : <WorkspacePending view="tests" />}
      </VStack>
    );
  }

  const { entry } = loaded;
  const current = entry.versions[0];
  const settings = changed && changed.loadedAt === detail.data!.loadedAt
    ? changed.settings
    : loaded.settings;
  const runs = [...loaded.runs, ...older.runs];
  const nextAfter = older.nextAfter === undefined ? loaded.nextAfter : older.nextAfter;
  const lastComplete = lastCompleteRun(entry.scopes);
  const loadOlder = async () => {
    const signal = detail.signal();
    if (!nextAfter || !signal) return;
    setLoadingMore(true);
    setMoreError(false);
    try {
      const page = await readRule(access, ruleId, nextAfter, signal);
      setOlder((previous) => ({ runs: [...previous.runs, ...page.runs], nextAfter: page.nextAfter ?? null }));
    } catch (failure) {
      if (!signal.aborted && !detail.rejectScope(failure)) setMoreError(true);
    } finally {
      if (!signal.aborted) setLoadingMore(false);
    }
  };

  return (
    <VStack gap={4} className="test-catalog">
      {crumbs(entry.title)}
      <VStack gap={1}>
        <HStack gap={3} wrap="wrap" vAlign="center">
          <Mark kind="connector" id={entry.provider} size="lg"><Heading level={2} ref={heading} tabIndex={-1}>{entry.title}</Heading></Mark>
        </HStack>
        {current && <Text type="body" color="secondary">{current.checks}</Text>}
      </VStack>
      {detail.status === "error" && (
        <Banner status="error" role="alert" title="Could not refresh this test."
          description={<>Showing results loaded <CheckTimestamp value={detail.data!.loadedAt.toISOString()} />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void detail.load()} />} />
      )}
      <div className="test-catalog-strip">
        <MetadataList orientation="horizontal" columns="multi">
          <MetadataListItem label="Latest result"><EntryState entry={entry} /></MetadataListItem>
          <MetadataListItem label="Last complete run">
            {lastComplete ? <DateText value={lastComplete} withTime /> : "No complete run"}
          </MetadataListItem>
          <MetadataListItem label="Source">{providerDisplay[entry.provider].label}</MetadataListItem>
          <MetadataListItem label="Runs">{cadenceText(entry.cadence)}</MetadataListItem>
          <MetadataListItem label="Version">{versionLabel(entry.version)}</MetadataListItem>
        </MetadataList>
      </div>
      {moreError && <Banner status="error" role="alert" title="Could not load older runs." />}
      <VStack gap={3}>
        <TabList value={section} onChange={(value) => setSection(value as Section)} hasDivider aria-label="Test sections">
          <Tab value="runs" label="Runs" />
          <Tab value="details" label="Details" />
          {settings.length > 0 && <Tab value="settings" label="Settings" />}
          <Tab value="mappings" label="Mappings" />
          <Tab value="versions" label="Versions" />
        </TabList>
        {section === "runs" && (
          <VStack as="section" aria-label="Runs" gap={3}>
            <Runs entry={entry} runs={runs} runHref={runHref} narrow={narrow} connects={opensSetup(access, entry)} more={Boolean(nextAfter)}
              loadingMore={loadingMore} onMore={() => void loadOlder()} />
          </VStack>
        )}
        {section === "details" && (
          <VStack as="section" aria-label="Details" gap={4}>
            <MetadataList orientation="vertical" label={labelPosition(narrow)}>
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
        {section === "settings" && settings.length > 0 && (
          <TestSettingsSection access={access} ruleId={entry.ruleId} settings={settings} narrow={narrow}
            onChanged={(next) => setChanged({ loadedAt: detail.data!.loadedAt, settings: next })}
            onAccessChange={onAccessChange} />
        )}
        {section === "mappings" && (
          <VStack as="section" aria-label="Mappings" gap={4}>
            <Mappings detail={loaded} reviewer={access.role === "reviewer"}
              adopts={access.role === "operator" && !lacksViewCapability(access, "frameworks")} />
          </VStack>
        )}
        {section === "versions" && (
          <VStack as="section" aria-label="Versions" gap={5}>
            {entry.versions.map((version, index) => (
              <VStack key={version.version} gap={2}>
                <Heading level={3}>{versionLabel(version.version)}{index === 0 ? " · runs now" : ""}</Heading>
                <Conditions version={version} narrow={narrow} />
              </VStack>
            ))}
          </VStack>
        )}
      </VStack>
    </VStack>
  );
}
