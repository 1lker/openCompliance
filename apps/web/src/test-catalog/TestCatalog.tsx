import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useMemo, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { useFrameworkResource, useIsNarrow } from "../framework-packs/useFrameworkPacks";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import { PageHeaderDescription } from "../ui/PageHeader";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { EntryState, lastCompleteRun, requirementsByFramework, ScopeResult, testHref, versionLabel, cadenceText } from "./display";
import TestRecord from "./TestRecord";
import CustomRuleRecord from "../custom-rules/CustomRuleRecord";
import CustomRules from "../custom-rules/CustomRules";
import { useCustomCatalog } from "../custom-rules/queries";
import { readCatalog, type TestCatalog as Catalog, type TestCatalogEntry, type UnknownTestRule } from "./transport";
import "./test-catalog.css";

function LastCompleteRun({ entry }: { entry: TestCatalogEntry }) {
  const value = lastCompleteRun(entry.scopes);
  return value ? <Text type="body"><DateText value={value} withTime /></Text> : <Text type="body" color="secondary">No complete run</Text>;
}

function Requirements({ entry }: { entry: TestCatalogEntry }) {
  return (
    <VStack gap={1}>
      {requirementsByFramework(entry.requirements).map((group) => (
        <Text type="body" key={group.key}>
          <Text type="supporting" color="secondary">{group.name}</Text>{" "}
          {group.codes.map((requirement, index) => (
            <span key={requirement.identifier}>
              {index > 0 && ", "}
              <span className="test-catalog-mono" title={requirement.title}>{requirement.identifier}</span>
            </span>
          ))}
        </Text>
      ))}
    </VStack>
  );
}

function UnknownRules({ rules, narrow }: { rules: UnknownTestRule[]; narrow: boolean }) {
  if (rules.length === 0) return null;
  const results = (rule: UnknownTestRule) => (
    <VStack gap={2}>
      {rule.scopes.map((scope) => (
        <VStack gap={1} key={scope.targetId}>
          <ScopeResult scope={scope} showTarget ruleKnown={false} />
          <Text type="supporting" color="secondary"><DateText value={scope.checkedAt} withTime /></Text>
        </VStack>
      ))}
    </VStack>
  );
  return (
    <VStack as="section" gap={3} aria-labelledby="unknown-tests-heading">
      <VStack gap={1}>
        <Heading level={2} id="unknown-tests-heading">Unknown tests</Heading>
        <Text type="supporting" color="secondary">Stored results name a rule this release does not describe.</Text>
      </VStack>
      <Table
        data={rules}
        idKey="ruleId"
        columns={[
          {
            key: "ruleId", header: "Rule",
            renderCell: (rule: UnknownTestRule) => (
              <VStack gap={1}>
                <Mark kind="connector" id={rule.provider}><Text type="body" className="test-catalog-mono">{rule.ruleId}</Text></Mark>
                <Text type="supporting" color="secondary">{providerDisplay[rule.provider].label} · Unknown rule</Text>
                {narrow && results(rule)}
              </VStack>
            ),
          },
          ...(narrow ? [] : [{ key: "scopes", header: "Latest result", renderCell: results }]),
        ]}
      />
    </VStack>
  );
}

function CatalogList({ access, onAccessChange }: { access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void }) {
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const catalog = useFrameworkResource<Catalog>(read, onAccessChange);
  const narrow = useIsNarrow();
  const [query, setQuery] = useState("");
  const custom = useCustomCatalog(access, query, onAccessChange);
  const entries = catalog.data?.value.entries ?? [];
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return needle
      ? entries.filter((entry) => `${entry.title} ${entry.ruleId} ${providerDisplay[entry.provider].label}`.toLowerCase().includes(needle))
      : entries;
  }, [entries, query]);

  if (catalog.status === "unavailable") return <EmptyState title="Tests unavailable" headingLevel={2} />;
  if (!catalog.data) {
    return catalog.status === "error" ? (
      <Banner status="error" role="alert" title="Could not load tests."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void catalog.load()} />} />
    ) : <WorkspacePending view="tests" />;
  }

  const titleCell = (entry: TestCatalogEntry) => (
    <VStack gap={1}>
      <Mark kind="connector" id={entry.provider}><Link href={testHref(entry.ruleId)} hasUnderline>{entry.title}</Link></Mark>
      <Text type="supporting" color="secondary">{providerDisplay[entry.provider].label} · {versionLabel(entry.version)}</Text>
      {narrow && <EntryState entry={entry} />}
      {narrow && <Text type="supporting" color="secondary">{cadenceText(entry.cadence)}</Text>}
    </VStack>
  );
  const columns = narrow
    ? [{ key: "title", header: "Test", renderCell: titleCell }]
    : [
      { key: "title", header: "Test", renderCell: titleCell },
      { key: "state", header: "Latest result", renderCell: (entry: TestCatalogEntry) => <EntryState entry={entry} /> },
      { key: "lastComplete", header: "Last complete run", renderCell: (entry: TestCatalogEntry) => <LastCompleteRun entry={entry} /> },
      { key: "cadence", header: "Runs", renderCell: (entry: TestCatalogEntry) => <Text type="body">{cadenceText(entry.cadence)}</Text> },
      { key: "requirements", header: "Supports", renderCell: (entry: TestCatalogEntry) => <Requirements entry={entry} /> },
    ];
  const reviewer = access.role === "reviewer";
  // "No tests to show" waits until a page of custom rules has answered for the search shown, or a page read before stays
  // shown under a failed read. Search tests stays while another page of them loads.
  const customTotal = custom.searchable && custom.data && (custom.current || custom.failure) ? custom.data.total : undefined;
  const noTests = entries.length === 0 && !custom.searching && customTotal === 0;
  const searchable = entries.length > 0 || custom.searching || (custom.data?.total ?? 0) > 0;

  return (
    <VStack gap={5} className="test-catalog">
      <PageHeaderDescription>
        {reviewer
          ? "Tests behind the records selected for your audit engagements."
          : "What each connected source checks, which version runs and how it has run so far."}
      </PageHeaderDescription>
      {catalog.status === "error" && (
        <Banner status="error" role="alert" title="Could not refresh tests."
          description={<>Showing results loaded <CheckTimestamp value={catalog.data.loadedAt.toISOString()} />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void catalog.load()} />} />
      )}
      {noTests && (
        <EmptyState headingLevel={2} title="No tests to show"
          description={reviewer
            ? "Tests appear here once the operator selects their results for your audit engagement."
            : "Connect a source to enable its tests."} />
      )}
      {searchable && (
        <VStack gap={3}>
          <HStack gap={3} wrap="wrap" vAlign="end" className="test-catalog-filters">
            <TextInput label="Search tests" value={query} onChange={setQuery} />
            {entries.length > 0 && (
              <Text type="supporting" role="status" className="test-catalog-count">
                {rows.length} of {entries.length} tests
              </Text>
            )}
          </HStack>
          {entries.length > 0 && (
            <Table
              data={rows}
              idKey="ruleId"
              columns={columns}
              emptyState={<EmptyState title="No tests match" isCompact
                actions={<Button label="Clear search" variant="secondary" onClick={() => setQuery("")} />} />}
            />
          )}
        </VStack>
      )}
      <CustomRules access={access} catalog={custom} narrow={narrow} onAccessChange={onAccessChange} />
      <UnknownRules rules={catalog.data.value.unknown} narrow={narrow} />
    </VStack>
  );
}

export default function TestCatalog({ access, search, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const params = new URLSearchParams(search);
  const ruleId = params.get("rule");
  if (ruleId) return <TestRecord key={ruleId} access={access} ruleId={ruleId} onAccessChange={onAccessChange} />;
  const customId = params.get("custom");
  if (customId) return <CustomRuleRecord key={customId} access={access} ruleId={customId} onAccessChange={onAccessChange} />;
  return <CatalogList access={access} onAccessChange={onAccessChange} />;
}
