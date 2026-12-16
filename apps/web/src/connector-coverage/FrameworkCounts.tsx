import { Link } from "@astryxdesign/core/Link";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { familyOfFramework } from "../framework-packs/frameworkFamilies";
import { packHref } from "../framework-packs/pack-display";
import { packKey } from "../framework-packs/transport";
import { workspaceHref } from "../routes/paths";
import { EmptyState, InlineFacts, Region, RegisterTable, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { SegmentedBar } from "../ui/SegmentedBar";
import {
  COMPLETE_RUN_COUNT_LABEL, COUNTING_RULE, INCOMPLETE_RUN_COUNT_LABEL, MANUAL_ONLY_COUNT_LABEL, NO_AUTOMATED_TEST,
} from "./counting";
import { countOf } from "./display";
import type { CoverageFramework } from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";

const FRAMEWORKS_HEADING_ID = "connector-coverage-frameworks";

/**
 * A framework shipped in parts (SOC 2) as one row: its active parts' counts summed under the family's name, opening
 * its first part's page. Every other framework stays as it is.
 */
function combineFamilies(frameworks: readonly CoverageFramework[]): CoverageFramework[] {
  const rows: CoverageFramework[] = [];
  const byFamily = new Map<string, CoverageFramework>();
  for (const framework of frameworks) {
    const found = framework.origin === "shipped" ? familyOfFramework(framework.framework) : undefined;
    if (!found) {
      rows.push(framework);
      continue;
    }
    const row = byFamily.get(found.family.id);
    if (!row) {
      const first = { ...framework, name: found.family.name };
      byFamily.set(found.family.id, first);
      rows.push(first);
      continue;
    }
    row.requirementCount += framework.requirementCount;
    row.withTest += framework.withTest;
    row.covered += framework.covered;
    row.manualOnly += framework.manualOnly;
    // The row opens the required part's page, wherever it is listed.
    if (found.required) Object.assign(row, { framework: framework.framework, edition: framework.edition });
  }
  return rows;
}

/**
 * For each active framework, one bar of its requirements in three parts: a connected test whose
 * latest run read its whole scope, an automated test (one that maps to the requirement directly)
 * without such a run, and manual evidence only. Every count stays as text, each with its total.
 */
export default function FrameworkCounts({ frameworks: packs }: { frameworks: CoverageFramework[] }) {
  const frameworks = combineFamilies(packs);
  const rows = frameworks.map((framework) => ({ ...framework, key: packKey(framework) }));
  const columns: TableColumn<CoverageFramework & { key: string }>[] = [{
    key: "framework",
    header: "Framework",
    renderCell: (framework) => (
      <TightStack>
        <Mark kind="framework" id={framework.framework}>
          <Link href={packHref(framework)}>{framework.name}</Link>
        </Mark>
        <InlineFacts
          items={[
            `${framework.edition} edition`,
            framework.withTest === 0
              ? NO_AUTOMATED_TEST
              : <Text as="span" type="supporting" color="secondary" hasTabularNumbers>{countOf(framework.withTest, framework.requirementCount)} with an automated test</Text>,
          ]}
        />
        <SegmentedBar
          total={framework.requirementCount}
          tone="solid"
          segments={[
            { label: COMPLETE_RUN_COUNT_LABEL, count: framework.covered, variant: "accent" },
            { label: INCOMPLETE_RUN_COUNT_LABEL, count: Math.max(framework.withTest - framework.covered, 0), variant: "warning" },
            { label: MANUAL_ONLY_COUNT_LABEL, count: framework.manualOnly, variant: "neutral" },
          ]}
        />
      </TightStack>
    ),
  }];
  return (
    <Region title="Frameworks" headingId={FRAMEWORKS_HEADING_ID}
      meta={frameworks.length > 0 ? `${frameworks.length} active` : undefined}
      description={frameworks.length > 0 ? (
        <>
          {COUNTING_RULE} Check{" "}
          <TextLink href={workspaceHref("frameworks")} type="inherit">Frameworks</TextLink>{" "}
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
          isOneColumnList
        />
      )}
    </Region>
  );
}
