import { connectorCount, connectorText } from "../connectors/connectorText";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { TestResultCell } from "../ui/status/TestResultCell";
import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { DigitalOceanTestRow } from "./catalog";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

function resourceCountText(row: DigitalOceanTestRow): string | null {
  if (row.evaluatedCount === null || row.evaluatedCount === 0) return null;
  const base = connectorText("providers.digitalocean.resourcesTotal", { count: row.evaluatedCount, amount: connectorCount(row.evaluatedCount) });
  if (row.failingCount && row.failingCount > 0) return connectorText("providers.digitalocean.failing", { v0: base, v1: row.failingCount });
  return base;
}

/** The 32 automated DigitalOcean posture tests and their latest recorded result. */
export default function DigitalOceanTestsTable({
  rows,
  finishedAt,
  running,
}: {
  rows: readonly DigitalOceanTestRow[];
  finishedAt: string | null;
  running: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  // Why the result is short of decided, under the test's title (one chip in the result column).
  const reasonLine = (row: DigitalOceanTestRow) => {
    const reason = row.coverageReasons.length > 0 ? reasonText(row.coverageReasons) : undefined;
    return reason ? <Text type="supporting" color="secondary">{reason}</Text> : null;
  };

  const resultCell = (row: DigitalOceanTestRow) => (
    <TestResultCell result={row.outcome} coverage={row.coverage} />
  );

  const checkedCell = (row: DigitalOceanTestRow) => (
    row.checkId && finishedAt ? (
      <TextLink href={evidenceHref(row.checkId)}><DateText value={finishedAt} withTime /><VisuallyHidden>{` · ${t("providers.common.openCheck2")}`}</VisuallyHidden></TextLink>
    ) : running ? (
      <LifecycleText kind="connector_run" state="running" />
    ) : (
      <Text color="secondary">{t("providers.common.notRunYet")}</Text>
    )
  );

  const narrowColumns: TableColumn<DigitalOceanTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(1),
      renderCell: (row) => {
        const count = resourceCountText(row);
        return (
          <TightStack>
            <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
            {reasonLine(row)}
            {count && <Text type="supporting" color="secondary">{count}</Text>}
            <InlineRow>
              {resultCell(row)}
              {row.checkId && finishedAt && (
                <Text type="supporting" color="secondary"><DateText value={finishedAt} withTime /></Text>
              )}
              {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck2")} />}
            </InlineRow>
          </TightStack>
        );
      },
    },
  ];

  const columns: TableColumn<DigitalOceanTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => {
        const count = resourceCountText(row);
        return (
          <TightStack>
            <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
            {reasonLine(row)}
            {count && <Text type="supporting" color="secondary">{count}</Text>}
          </TightStack>
        );
      },
    },
    {
      key: "result",
      header: t("providers.common.result"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: resultCell,
    },
    {
      key: "checked",
      header: t("providers.common.checked"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: checkedCell,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.digitalocean.digitaloceanTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
