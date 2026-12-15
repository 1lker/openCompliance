import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { packHref } from "../framework-packs/pack-display";
import { packKey } from "../framework-packs/transport";
import { workspaceHref } from "../routes/paths";
import { EmptyState, InlineFacts, Region, RegisterTable, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { COMPLETE_RUN_COUNT_LABEL, COUNTING_RULE, NO_AUTOMATED_TEST } from "./counting";
import { countOf } from "./display";
import type { CoverageFramework } from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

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
    <TightStack>
      <Mark kind="framework" id={framework.framework}><Link href={packHref(framework)}>{framework.name}</Link></Mark>
      <Text type="supporting" color="secondary">{framework.edition} edition</Text>
    </TightStack>
  );
}

/**
 * For each active framework, how many of its requirements have an automated test (a test that maps
 * to the requirement directly), only manual evidence, or a connected connector's test whose latest
 * run read its whole scope. Counts only, each with its total.
 */
export default function FrameworkCounts({ frameworks }: { frameworks: CoverageFramework[] }) {
  const rows = frameworks.map((framework) => ({ ...framework, key: packKey(framework) }));
  const narrowColumns: TableColumn<CoverageFramework & { key: string }>[] = [{
    key: "framework",
    header: "Framework",
    renderCell: (framework) => (
      <TightStack>
        <Mark kind="framework" id={framework.framework}>
          <Link href={packHref(framework)}>{framework.name}</Link>
        </Mark>
        <InlineFacts
          items={[
            framework.withTest === 0
              ? NO_AUTOMATED_TEST
              : <Text as="span" type="supporting" color="secondary" hasTabularNumbers>{countOf(framework.withTest, framework.requirementCount)} with a test</Text>,
            <Text as="span" type="supporting" color="secondary" hasTabularNumbers>{countOf(framework.manualOnly, framework.requirementCount)} manual</Text>,
            <Text as="span" type="supporting" color="secondary" hasTabularNumbers>{COMPLETE_RUN_COUNT_LABEL}: {countOf(framework.covered, framework.requirementCount)}</Text>,
          ]}
        />
      </TightStack>
    ),
  }];
  const columns: TableColumn<CoverageFramework & { key: string }>[] = [
    { key: "framework", header: "Framework", width: proportional(2, { minWidth: 0 }), renderCell: frameworkName },
    { key: "withTest", header: "With an automated test", renderCell: (framework) => <WithTest framework={framework} /> },
    { key: "manualOnly", header: "Manual evidence only", renderCell: (framework) => <Count framework={framework} count={framework.manualOnly} /> },
    { key: "covered", header: COMPLETE_RUN_COUNT_LABEL, renderCell: (framework) => <Count framework={framework} count={framework.covered} /> },
  ];
  return (
    <Region title="Frameworks" headingId={FRAMEWORKS_HEADING_ID}
      meta={frameworks.length > 0 ? `${frameworks.length} active` : undefined}
      description={frameworks.length > 0 ? (
        <>
          {COUNTING_RULE} Check{" "}
          <Link href={workspaceHref("frameworks")} type="inherit" hasUnderline>Frameworks</Link>{" "}
          to see which requirements also have a control.
        </>
      ) : undefined}>
      {frameworks.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint="Activate a framework to see which of its requirements the connectors can test."
          action={<ActionLink href={workspaceHref("frameworks")} label="Open Frameworks" />}
        >
          No framework is active
        </EmptyState>
      ) : (
        <RegisterTable
          kind="records"
          aria-label="Requirements by framework"
          data={rows}
          idKey="key"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
    </Region>
  );
}
