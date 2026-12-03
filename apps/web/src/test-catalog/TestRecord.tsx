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
import { useFrameworkResource, useIsNarrow } from "../framework-packs/useFrameworkPacks";
import { evidenceHref } from "../overview-workflow/workflowState";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { cadenceText, EntryState, lastCompleteRun, PROVIDER_LABELS, reasonText, testHref, versionLabel } from "./display";
import { readRule, type TestRuleDetail, type TestRuleVersion, type TestRun } from "./transport";

type Section = "runs" | "details" | "mappings" | "versions";

function conditionItems(version: TestRuleVersion) {
  return [
    <MetadataListItem key="checks" label="What it checks">{version.checks}</MetadataListItem>,
    <MetadataListItem key="passes" label="Passes when">{version.passesWhen}</MetadataListItem>,
    <MetadataListItem key="fails" label="Fails when">{version.failsWhen}</MetadataListItem>,
    <MetadataListItem key="insufficient" label="Insufficient evidence when">{version.insufficientWhen}</MetadataListItem>,
  ];
}

function Conditions({ version }: { version: TestRuleVersion }) {
  return <MetadataList orientation="vertical">{conditionItems(version)}</MetadataList>;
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

function Runs({ runs, narrow, more, loadingMore, onMore }: {
  runs: TestRun[];
  narrow: boolean;
  more: boolean;
  loadingMore: boolean;
  onMore: () => void;
}) {
  const checked = (run: TestRun) => (
    <VStack gap={1}>
      <Link href={evidenceHref(run.checkId)} hasUnderline><DateText value={run.checkedAt} withTime /></Link>
      {narrow && <Text type="supporting" color="secondary">{run.targetName} · {runVersion(run)}</Text>}
      {narrow && <RunResult run={run} />}
    </VStack>
  );
  return (
    <VStack gap={3}>
      <Table
        data={runs}
        idKey="checkId"
        emptyState={<EmptyState title="No runs yet" description="Runs appear here after the source collects its first result." isCompact />}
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

function Mappings({ detail, reviewer }: { detail: TestRuleDetail; reviewer: boolean }) {
  const { entry, controls } = detail;
  return (
    <VStack gap={5}>
      {!reviewer && (
        <VStack as="section" gap={2} aria-labelledby="test-controls-heading">
          <Heading level={3} id="test-controls-heading">Controls that pin this test</Heading>
          <Table
            data={controls}
            idKey="controlId"
            emptyState={<EmptyState title="No control pins this test" isCompact
              description="Link a result of this test to a control from the control's evidence." />}
            columns={[
              {
                key: "title", header: "Control",
                renderCell: (control) => (
                  <Link href={`/?${new URLSearchParams({ view: "controls", control: control.controlId })}`} hasUnderline>{control.title}</Link>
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
            { key: "identifier", header: "Requirement", renderCell: (requirement) => <Text type="body" className="test-catalog-mono">{requirement.identifier}</Text> },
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
  const loaded = detail.data?.value;

  useLayoutEffect(() => {
    if (loaded) heading.current?.focus();
  }, [loaded?.entry.ruleId]); // eslint-disable-line react-hooks/exhaustive-deps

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
          <Heading level={2} ref={heading} tabIndex={-1}>{entry.title}</Heading>
        </HStack>
        {current && <Text type="body" color="secondary">{current.checks}</Text>}
      </VStack>
      {detail.status === "error" && (
        <Banner status="error" role="alert" title="Could not refresh this test."
          description={<>Showing results loaded <CheckTimestamp value={detail.data!.loadedAt.toISOString()} compact />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void detail.load()} />} />
      )}
      <div className="test-catalog-strip">
        <MetadataList orientation="horizontal" columns="multi">
          <MetadataListItem label="Latest result"><EntryState entry={entry} /></MetadataListItem>
          <MetadataListItem label="Last complete run">
            {lastComplete ? <DateText value={lastComplete} withTime /> : "No complete run"}
          </MetadataListItem>
          <MetadataListItem label="Source">{PROVIDER_LABELS[entry.provider]}</MetadataListItem>
          <MetadataListItem label="Runs">{cadenceText(entry.cadence)}</MetadataListItem>
          <MetadataListItem label="Version">{versionLabel(entry.version)}</MetadataListItem>
        </MetadataList>
      </div>
      {moreError && <Banner status="error" role="alert" title="Could not load older runs." />}
      <VStack gap={3}>
        <TabList value={section} onChange={(value) => setSection(value as Section)} hasDivider aria-label="Test sections">
          <Tab value="runs" label="Runs" />
          <Tab value="details" label="Details" />
          <Tab value="mappings" label="Mappings" />
          <Tab value="versions" label="Versions" />
        </TabList>
        {section === "runs" && (
          <VStack as="section" aria-label="Runs" gap={3}>
            <Runs runs={runs} narrow={narrow} more={Boolean(nextAfter)} loadingMore={loadingMore} onMore={() => void loadOlder()} />
          </VStack>
        )}
        {section === "details" && (
          <VStack as="section" aria-label="Details" gap={4}>
            <MetadataList orientation="vertical">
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
        {section === "mappings" && (
          <VStack as="section" aria-label="Mappings" gap={4}>
            <Mappings detail={loaded} reviewer={access.role === "reviewer"} />
          </VStack>
        )}
        {section === "versions" && (
          <VStack as="section" aria-label="Versions" gap={5}>
            {entry.versions.map((version, index) => (
              <VStack key={version.version} gap={2}>
                <Heading level={3}>{versionLabel(version.version)}{index === 0 ? " · runs now" : ""}</Heading>
                <Conditions version={version} />
              </VStack>
            ))}
          </VStack>
        )}
      </VStack>
    </VStack>
  );
}
