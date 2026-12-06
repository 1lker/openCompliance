import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Button } from "@astryxdesign/core/Button";
import { Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { packHref } from "../framework-packs/pack-display";
import { packKey } from "../framework-packs/transport";
import { Mark } from "../ui/marks/Mark";
import { Region } from "../ui/Region";
import { workspaceHref } from "../routes/paths";
import { COMPLETE_RUN_COUNT_LABEL, COUNTING_RULE, NO_AUTOMATED_TEST } from "./counting";
import { countOf } from "./display";
import type { CoverageFramework } from "./transport";

const FRAMEWORKS_HEADING_ID = "connector-coverage-frameworks";

function Count({ framework, count, isSupporting }: { framework: CoverageFramework; count: number; isSupporting?: boolean }) {
  return <Text as="span" type={isSupporting ? "supporting" : undefined} hasTabularNumbers>{countOf(count, framework.requirementCount)}</Text>;
}

/** The count of requirements with an automated test, or the plain fact that the framework has none. */
function WithTest({ framework, isSupporting }: { framework: CoverageFramework; isSupporting?: boolean }) {
  return framework.withTest === 0
    ? <Text as="span" type={isSupporting ? "supporting" : undefined} color="secondary">{NO_AUTOMATED_TEST}</Text>
    : <Count framework={framework} count={framework.withTest} isSupporting={isSupporting} />;
}

function frameworkName(framework: CoverageFramework) {
  return (
    <VStack gap={0.5}>
      <Mark kind="framework" id={framework.framework}><Link href={packHref(framework)} hasUnderline>{framework.name}</Link></Mark>
      <Text type="supporting" color="secondary">{framework.edition} edition</Text>
    </VStack>
  );
}

/**
 * For each active framework, how many of its requirements have an automated test (a test that maps
 * to the requirement directly), only manual evidence, or a connected connector's test whose latest
 * run read its whole scope. Counts only, each with its total.
 */
export default function FrameworkCounts({ frameworks, isNarrow }: { frameworks: CoverageFramework[]; isNarrow: boolean }) {
  const rows = frameworks.map((framework) => ({ ...framework, key: packKey(framework) }));
  const columns: TableColumn<CoverageFramework & { key: string }>[] = isNarrow
    ? [{
      key: "framework", header: "Framework",
      renderCell: (framework) => (
        <VStack gap={1}>
          {frameworkName(framework)}
          {framework.withTest === 0 ? <WithTest framework={framework} isSupporting />
            : <Text type="supporting">With an automated test: <WithTest framework={framework} isSupporting /></Text>}
          <Text type="supporting">Manual evidence only: <Count framework={framework} count={framework.manualOnly} isSupporting /></Text>
          <Text type="supporting">{COMPLETE_RUN_COUNT_LABEL}: <Count framework={framework} count={framework.covered} isSupporting /></Text>
        </VStack>
      ),
    }]
    : [
      { key: "framework", header: "Framework", renderCell: frameworkName },
      { key: "withTest", header: "With an automated test", renderCell: (framework) => <WithTest framework={framework} /> },
      { key: "manualOnly", header: "Manual evidence only", renderCell: (framework) => <Count framework={framework} count={framework.manualOnly} /> },
      { key: "covered", header: COMPLETE_RUN_COUNT_LABEL, renderCell: (framework) => <Count framework={framework} count={framework.covered} /> },
    ];
  return (
    <Region title="Frameworks" headingId={FRAMEWORKS_HEADING_ID}
      meta={frameworks.length > 0 ? `${frameworks.length} active` : undefined}
      description={frameworks.length > 0 ? (
        <>
          {COUNTING_RULE} It can count here and still have no control; the{" "}
          <Link href={workspaceHref("frameworks")} type="inherit" hasUnderline>Frameworks</Link> list shows which requirements have one.
        </>
      ) : undefined}>
      {frameworks.length === 0 ? (
        <EmptyState title="No framework is active" isCompact headingLevel={3}
          description="Activate a framework to see which of its requirements the connectors can test."
          actions={<Button label="Open Frameworks" variant="secondary" href={workspaceHref("frameworks")} />} />
      ) : (
        <Table aria-label="Requirements by framework" data={rows} idKey="key" density="compact" verticalAlign="top" columns={columns} />
      )}
    </Region>
  );
}
