import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useFrameworkResource, useIsNarrow } from "../framework-packs/useFrameworkPacks";
import { evidenceHref } from "../overview-workflow/workflowState";
import { workspaceHref } from "../routes/paths";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ReportStateText } from "./CustomRules";
import { cadenceLabel, COVERAGE_LABELS, readCustomRule, type CustomRuleDetail, type CustomRuleResult } from "./transport";

function ResultCell({ result }: { result: CustomRuleResult }) {
  return (
    <VStack gap={1}>
      <CheckResultBadge result={result.result} />
      {result.coverage !== "complete" && (
        <Text type="supporting" color="secondary">
          Coverage {COVERAGE_LABELS[result.coverage].toLowerCase()}{result.coverageReason ? `: ${result.coverageReason}` : ""}
        </Text>
      )}
    </VStack>
  );
}

function SourceCell({ result }: { result: CustomRuleResult }) {
  return (
    <VStack gap={1}>
      <Link href={evidenceHref(result.checkId)} hasUnderline><DateText value={result.checkedAt} withTime /></Link>
      <Text type="supporting" color="secondary">Self-reported · <bdi>{result.tokenName}</bdi></Text>
    </VStack>
  );
}

/** DESIGN.md pattern 1 (record detail): a custom rule, whether it is reported, and its self-reported results. */
export default function CustomRuleRecord({ access, ruleId, onAccessChange }: {
  access: WorkspaceAccess;
  ruleId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const read = useCallback((signal: AbortSignal) => readCustomRule(access, ruleId, null, signal), [access, ruleId]);
  const detail = useFrameworkResource<CustomRuleDetail>(read, onAccessChange);
  const narrow = useIsNarrow();
  const heading = useRef<HTMLHeadingElement>(null);
  const [older, setOlder] = useState<{ results: CustomRuleResult[]; nextAfter?: string | null }>({ results: [] });
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState(false);
  const loaded = detail.data?.value;
  useRecordTitle(loaded?.entry.rule.title);

  useLayoutEffect(() => {
    if (loaded) heading.current?.focus();
  }, [loaded?.entry.rule.id]);

  const crumbs = (title: string) => (
    <Breadcrumbs label="Test navigation">
      <BreadcrumbItem href={testHref()}>Tests</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.status === "unavailable") {
    return (
      <VStack gap={4} className="test-catalog">
        {crumbs("Custom rule")}
        <EmptyState title="Custom rule unavailable" description="This rule is not in the catalog for your workspace." headingLevel={2}
          actions={<Link href={testHref()} hasUnderline>Back to tests</Link>} />
      </VStack>
    );
  }
  if (!loaded) {
    return (
      <VStack gap={4} className="test-catalog">
        {crumbs("Custom rule")}
        {detail.status === "error" ? (
          <Banner status="error" role="alert" title="Could not load this rule."
            endContent={<Button label="Retry" variant="secondary" onClick={() => void detail.load()} />} />
        ) : <WorkspacePending view="tests" />}
      </VStack>
    );
  }

  const { entry } = loaded;
  const { rule } = entry;
  const results = [...loaded.results, ...older.results];
  const nextAfter = older.nextAfter === undefined ? loaded.nextAfter : older.nextAfter;
  const loadOlder = async () => {
    const signal = detail.signal();
    if (!nextAfter || !signal) return;
    setLoadingMore(true);
    setMoreError(false);
    try {
      const page = await readCustomRule(access, ruleId, nextAfter, signal);
      setOlder((previous) => ({ results: [...previous.results, ...page.results], nextAfter: page.nextAfter }));
    } catch (failure) {
      if (!signal.aborted && !detail.rejectScope(failure)) setMoreError(true);
    } finally {
      if (!signal.aborted) setLoadingMore(false);
    }
  };
  const columns = narrow
    ? [{
      key: "subject", header: "Result",
      renderCell: (result: CustomRuleResult) => (
        <VStack gap={1}>
          <Text type="body" className="test-catalog-mono">{result.subject}</Text>
          <ResultCell result={result} />
          <SourceCell result={result} />
        </VStack>
      ),
    }]
    : [
      { key: "subject", header: "Subject", renderCell: (result: CustomRuleResult) => <Text type="body" className="test-catalog-mono">{result.subject}</Text> },
      { key: "result", header: "Result", renderCell: (result: CustomRuleResult) => <ResultCell result={result} /> },
      { key: "observed", header: "Observed", renderCell: (result: CustomRuleResult) => <SourceCell result={result} /> },
    ];

  return (
    <VStack gap={4} className="test-catalog">
      {crumbs(rule.title)}
      <VStack gap={1}>
        <Heading level={2} ref={heading} tabIndex={-1}>{rule.title}</Heading>
        <Text type="body" color="secondary">{rule.description}</Text>
      </VStack>
      {detail.status === "error" && (
        <Banner status="error" role="alert" title="Could not refresh this rule."
          description={<>Showing results loaded <CheckTimestamp value={detail.data!.loadedAt.toISOString()} />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void detail.load()} />} />
      )}
      <div className="test-catalog-strip">
        <MetadataList orientation="horizontal" columns="multi">
          <MetadataListItem label="State"><ReportStateText entry={entry} /></MetadataListItem>
          <MetadataListItem label="Last reported">
            {entry.latestReportedAt ? <DateText value={entry.latestReportedAt} withTime /> : "Never"}
          </MetadataListItem>
          <MetadataListItem label="Expected">{cadenceLabel(rule.cadenceHours)}</MetadataListItem>
          <MetadataListItem label="Source">Self-reported through an API token</MetadataListItem>
          <MetadataListItem label="Identifier"><Identifier value={rule.id} label="rule identifier" /></MetadataListItem>
        </MetadataList>
      </div>
      <Region title="Results" meta={results.length > 0 ? "Newest first" : undefined}>
        {moreError && <Banner status="error" role="alert" title="Could not load older results." />}
        {results.length === 0 ? (
          <Text type="body" color="secondary">
            No result yet. A script reports one with an API token that holds the push scope for this rule.
          </Text>
        ) : (
          <VStack gap={3}>
            <Table data={results} idKey="checkId" columns={columns} />
            {nextAfter && (
              <Button label="Show older results" variant="secondary" isLoading={loadingMore} onClick={() => void loadOlder()} />
            )}
          </VStack>
        )}
      </Region>
      <Region title="Definition">
        <MetadataList orientation="vertical" label={{ position: narrow ? "top" : "start" }}>
          <MetadataListItem label="Passes when">{rule.passesWhen}</MetadataListItem>
          <MetadataListItem label="Fails when">{rule.failsWhen}</MetadataListItem>
          <MetadataListItem label="Without complete coverage">
            A result that is incomplete or states no coverage is insufficient evidence; a failure stays a failure.
          </MetadataListItem>
          <MetadataListItem label="Defined">
            <Person person={rule.createdBy} secondary={<DateText value={rule.createdAt} />} />
          </MetadataListItem>
        </MetadataList>
      </Region>
      {access.role === "operator" && (
        <Region title="Pinned to controls">
          {loaded.controls.length === 0 ? (
            <Text type="body" color="secondary">No control pins a result of this rule yet. Pin one from the control's evidence.</Text>
          ) : (
            <VStack gap={1}>
              {loaded.controls.map((control) => (
                <Link key={control.controlId}
                  href={workspaceHref("controls", { control: control.controlId, revision: String(control.controlRevision) })}
                  hasUnderline>{control.title}</Link>
              ))}
            </VStack>
          )}
        </Region>
      )}
    </VStack>
  );
}
