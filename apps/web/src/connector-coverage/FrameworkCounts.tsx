import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { packHref } from "../framework-packs/pack-display";
import { packKey } from "../framework-packs/transport";
import { workspaceHref } from "../routes/paths";
import { Fact } from "../ui/Fact";
import { Mark } from "../ui/marks/Mark";
import { Region } from "../ui/Region";
import { COMPLETE_RUN_COUNT_LABEL, COUNTING_RULE, NO_AUTOMATED_TEST } from "./counting";
import { countOf } from "./display";
import type { CoverageFramework } from "./transport";

const FRAMEWORKS_HEADING_ID = "connector-coverage-frameworks";

function Count({ framework, count }: { framework: CoverageFramework; count: number }) {
  return <Text as="span" hasTabularNumbers>{countOf(count, framework.requirementCount)}</Text>;
}

/** The count of requirements with an automated test, or the plain fact that the framework has none. */
function WithTest({ framework }: { framework: CoverageFramework }) {
  return framework.withTest === 0
    ? <Text as="span" color="secondary">{NO_AUTOMATED_TEST}</Text>
    : <Count framework={framework} count={framework.withTest} />;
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
        <VStack gap={0.5}>
          <Mark kind="framework" id={framework.framework}>
            <Link href={packHref(framework)} hasUnderline>{framework.name}</Link>
          </Mark>
          <Text type="supporting" color="secondary" hasTabularNumbers className="oc-facts-line">
            <Fact>{framework.edition} edition</Fact>
            <Fact>
              {framework.withTest === 0
                ? NO_AUTOMATED_TEST
                : <>{countOf(framework.withTest, framework.requirementCount)} with a test</>}
            </Fact>
            <Fact>{countOf(framework.manualOnly, framework.requirementCount)} manual</Fact>
            <Fact>{COMPLETE_RUN_COUNT_LABEL}: {countOf(framework.covered, framework.requirementCount)}</Fact>
          </Text>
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
          actions={<Link href={workspaceHref("frameworks")} hasUnderline>Open Frameworks</Link>} />
      ) : (
        <Table aria-label="Requirements by framework" data={rows} idKey="key" density="compact" dividers="rows" hasHover
          verticalAlign="middle" columns={columns} />
      )}
    </Region>
  );
}
