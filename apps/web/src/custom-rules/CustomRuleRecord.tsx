import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { useIsNarrow } from "../framework-packs/useFrameworkPacks";
import { evidenceHref } from "../overview-workflow/workflowState";
import { useNarrowViewport } from "../policies/useNarrowViewport";
import { withRequestTimeout } from "../requestTimeout";
import { workspaceHref } from "../routes/paths";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ReportStateText, ResultCounts } from "./CustomRules";
import { cadenceLabel, COVERAGE_LABELS, readCustomRule, type CustomRuleResult } from "./transport";

function ResultCell({ result }: { result: CustomRuleResult }) {
  return (
    <HStack gap={2} vAlign="center" wrap="wrap">
      <CheckResultBadge result={result.result} />
      {result.coverage !== "complete" && (
        <Text type="supporting" color="secondary">
          Coverage {COVERAGE_LABELS[result.coverage].toLowerCase()}{result.coverageReason ? `: ${result.coverageReason}` : ""}
        </Text>
      )}
    </HStack>
  );
}

/**
 * When the result was observed and the token that pushed it, on one line. An operator follows the time to the check
 * on Evidence; a reviewer reads checks only through their engagement, so for them it is plain text.
 */
function SourceLine({ result, links }: { result: CustomRuleResult; links: boolean }) {
  const time = <DateText value={result.checkedAt} withTime />;
  return (
    <Text type="supporting" color="secondary">
      {links ? <Link href={evidenceHref(result.checkId)} hasUnderline>{time}</Link> : time}
      {" · Self-reported · "}<bdi>{result.tokenName}</bdi>
    </Text>
  );
}

/** DESIGN.md pattern 1 (record detail): a custom rule, whether it is reported, and its self-reported results. */
export default function CustomRuleRecord({ access, ruleId }: { access: WorkspaceAccess; ruleId: string }) {
  // Page n of the results reads after the cursor that ended page n - 1.
  const [cursors, setCursors] = useState<string[]>([]);
  const after = cursors.at(-1) ?? null;
  const detail = useQuery({
    queryKey: ["custom-rule", ...sessionScopeKey(access), ruleId, after],
    queryFn: ({ signal }) => readCustomRule(access, ruleId, after, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
  const narrow = useIsNarrow();
  const stacked = useNarrowViewport();
  const heading = useRef<HTMLHeadingElement>(null);
  const loaded = detail.data;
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

  const failure = detail.error;
  if (!loaded && (failure instanceof ControlScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status)))) {
    return (
      <VStack gap={4} className="test-catalog">
        {crumbs("Custom rule")}
        <EmptyState title="Custom rule unavailable" description="This rule is not in the catalog for your workspace." headingLevel={2}
          actions={<Link href={testHref()} hasUnderline>Back to tests</Link>} />
      </VStack>
    );
  }
  const retry = <Button label="Retry" variant="secondary" onClick={() => void detail.refetch()} />;
  if (!loaded) {
    return (
      <VStack gap={4} className="test-catalog">
        {crumbs("Custom rule")}
        {detail.isError
          ? <Banner status="error" role="alert" title="Could not load this rule." endContent={retry} />
          : <WorkspacePending view="tests" />}
      </VStack>
    );
  }

  const { entry, results } = loaded;
  const { rule } = entry;
  const links = access.role === "operator";
  const page = cursors.length + 1;
  const goTo = (target: number) => {
    if (detail.isPlaceholderData) return;
    if (target > page && loaded.nextAfter) setCursors([...cursors, loaded.nextAfter]);
    else if (target < page) setCursors(cursors.slice(0, target - 1));
  };
  const columns = narrow
    ? [{
      key: "subject", header: "Result",
      renderCell: (result: CustomRuleResult) => (
        <VStack gap={1}>
          <Text type="body" className="test-catalog-mono">{result.subject}</Text>
          <ResultCell result={result} />
          <SourceLine result={result} links={links} />
        </VStack>
      ),
    }]
    : [
      { key: "subject", header: "Subject", renderCell: (result: CustomRuleResult) => <Text type="body" className="test-catalog-mono">{result.subject}</Text> },
      { key: "result", header: "Result", renderCell: (result: CustomRuleResult) => <ResultCell result={result} /> },
      { key: "observed", header: "Observed", renderCell: (result: CustomRuleResult) => <SourceLine result={result} links={links} /> },
    ];

  return (
    <VStack gap={4} className="test-catalog">
      {crumbs(rule.title)}
      <VStack gap={1}>
        <Heading level={2} ref={heading} tabIndex={-1}>{rule.title}</Heading>
        <Text type="body" color="secondary">{rule.description}</Text>
      </VStack>
      {detail.isError && (
        <Banner status="warning" role="status" title="Could not refresh this rule."
          description={<>Showing results loaded <CheckTimestamp value={new Date(detail.dataUpdatedAt).toISOString()} />.</>}
          endContent={retry} />
      )}
      <Panel>
        <MetadataList orientation={stacked ? "vertical" : "horizontal"} columns={stacked ? undefined : "multi"}
          label={stacked ? { position: "top" } : undefined}>
          <MetadataListItem label="State"><ReportStateText entry={entry} /></MetadataListItem>
          <MetadataListItem label="Latest results"><ResultCounts results={entry.results} /></MetadataListItem>
          <MetadataListItem label="Last reported">
            {entry.latestReportedAt ? <DateText value={entry.latestReportedAt} withTime /> : "Never"}
          </MetadataListItem>
          <MetadataListItem label="Expected">{cadenceLabel(rule.cadenceHours)}</MetadataListItem>
          <MetadataListItem label="Source">Self-reported through an API token</MetadataListItem>
        </MetadataList>
      </Panel>
      <Region title="Results" level={3} meta={results.length > 0 ? "Newest first" : undefined}>
        {results.length === 0 && page === 1 ? (
          <EmptyState isCompact headingLevel={4} title="No result yet"
            description="A script reports one with an API token that holds the push scope for this rule." />
        ) : (
          <VStack gap={3}>
            <Table data={results} idKey="checkId" columns={columns} />
            {(page > 1 || loaded.nextAfter) && (
              <Pagination variant="none" page={page} hasMore={Boolean(loaded.nextAfter)} onChange={goTo}
                isDisabled={detail.isPlaceholderData} label="Result pages" />
            )}
          </VStack>
        )}
      </Region>
      <Region title="Definition" level={3}>
        <MetadataList orientation="vertical" label={{ position: narrow ? "top" : "start" }}>
          <MetadataListItem label="Identifier"><Identifier value={rule.id} label="rule identifier" isWhole /></MetadataListItem>
          <MetadataListItem label="Passes when">{rule.passesWhen}</MetadataListItem>
          <MetadataListItem label="Fails when">{rule.failsWhen}</MetadataListItem>
          <MetadataListItem label="Without complete coverage">
            A result that is incomplete or states no coverage is insufficient evidence; a failure stays a failure.
          </MetadataListItem>
          <MetadataListItem label="Defined">
            <Person person={rule.createdBy} secondary={<DateText value={rule.createdAt} />} inline />
          </MetadataListItem>
        </MetadataList>
      </Region>
      {access.role === "operator" && (
        <Region title="Pinned to controls" level={3}>
          {loaded.controls.length === 0 ? (
            <EmptyState isCompact headingLevel={4} title="Not pinned yet"
              description="Pin one of this rule's results from a control's evidence." />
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
