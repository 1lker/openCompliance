import { connectorCount } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { familyOfFramework } from "../framework-packs/frameworkFamilies";
import { packHref } from "../framework-packs/pack-display";
import { packKey } from "../framework-packs/transport";
import { workspaceHref } from "../routes/paths";
import { EmptyState, InlineFacts, Region, RegisterTable, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { SegmentedBar, SegmentLegend } from "../ui/SegmentedBar";
import {
  completeRunCountLabel, incompleteRunCountLabel, manualOnlyCountLabel, noAutomatedTest,
} from "./counting";
import { countOf } from "./display";
import type { CoverageFramework } from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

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

/** The three parts every framework's bar has, in the order the bar draws them. */
function parts(framework?: CoverageFramework) {
  return [
    { label: completeRunCountLabel(), count: framework?.covered ?? 0, variant: "accent" as const },
    { label: incompleteRunCountLabel(), count: framework ? Math.max(framework.withTest - framework.covered, 0) : 0, variant: "warning" as const },
    { label: manualOnlyCountLabel(), count: framework?.manualOnly ?? 0, variant: "neutral" as const },
  ];
}

/**
 * For each active framework, one bar of its requirements in three parts: a connected test whose
 * latest run read its whole scope, an automated test (one that maps to the requirement directly)
 * without such a run, and manual evidence only. Every count stays as text, each with its total.
 */
export default function FrameworkCounts({ frameworks: packs }: { frameworks: CoverageFramework[] }) {
  const frameworks = combineFamilies(packs);
  const { t } = useTranslation("evidence-connectors");
  const rows = frameworks.map((framework) => ({ ...framework, key: packKey(framework) }));
  const columns: TableColumn<CoverageFramework & { key: string }>[] = [{
    key: "framework",
    header: t("connectors.framework"),
    renderCell: (framework) => (
      <TightStack>
        <Mark kind="framework" id={framework.framework}>
          <Link href={packHref(framework)}>{framework.name}</Link>
        </Mark>
        <InlineFacts
          items={[
            t("connectors.edition", { edition: framework.edition }),
            framework.withTest === 0
              ? noAutomatedTest()
              : <Text as="span" type="supporting" color="secondary" hasTabularNumbers>{t("connectors.automatedCount", { fraction: countOf(framework.withTest, framework.requirementCount) })}</Text>,
          ]}
        />
        {/* The parts are named once above the list; each bar shows its counts (DESIGN.md: nothing said twice). */}
        <SegmentedBar total={framework.requirementCount} tone="solid" segments={parts(framework)} isCountOnlyLegend={rows.length > 1} />
      </TightStack>
    ),
  }];
  return (
    <Region title={t("connectors.frameworks")} headingId={FRAMEWORKS_HEADING_ID}
      meta={frameworks.length > 0 ? t("connectors.active", { number: connectorCount(frameworks.length) }) : undefined}>
      {frameworks.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={t("connectors.activateAFrameworkToSeeWhichOf")}
          action={<ActionLink href={workspaceHref("frameworks")} label={t("connectors.openFrameworks")} />}
        >
          {t("connectors.noFrameworkIsActiveDetail")}
        </EmptyState>
      ) : (
        <>
        {rows.length > 1 && <SegmentLegend segments={parts()} tone="solid" />}
        <RegisterTable
          kind="records"
          aria-label={t("connectors.requirementsByFramework")}
          data={rows}
          idKey="key"
          columns={columns}
          isOneColumnList
        />
        </>
      )}
    </Region>
  );
}
