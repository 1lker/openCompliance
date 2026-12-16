import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { DigitalOceanTestRow } from "./catalog";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

function resourceCountText(row: DigitalOceanTestRow): string | null {
  if (row.evaluatedCount === null || row.evaluatedCount === 0) return null;
  const base = connectorText("providers.digitalocean.resourcesTotal", { count: row.evaluatedCount, amount: formatCount(row.evaluatedCount) });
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const resultCell = (row: DigitalOceanTestRow) => (
    <TightStack>
      <CheckResultBadge result={row.outcome} />
      {row.coverage && (
        <CoverageText
          coverage={row.coverage}
          detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons) : undefined}
        />
      )}
    </TightStack>
  );

  const checkedCell = (row: DigitalOceanTestRow) => (
    row.checkId && finishedAt ? (
      <TightStack>
        <DateText value={finishedAt} withTime />
        <ActionLink isFlush href={evidenceHref(row.checkId)} label={tProvider("providers.common.openCheck2")} />
      </TightStack>
    ) : running ? (
      <LifecycleText kind="connector_run" state="running" />
    ) : (
      <Text color="secondary">{tProvider("providers.common.notRunYet")}</Text>
    )
  );

  const narrowColumns: TableColumn<DigitalOceanTestRow>[] = [
    {
      key: "test",
      header: tProvider("providers.common.test"),
      width: proportional(1),
      renderCell: (row) => {
        const count = resourceCountText(row);
        return (
          <TightStack>
            <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
            {count && <Text type="supporting" color="secondary">{count}</Text>}
            <InlineRow>
              {resultCell(row)}
              {row.checkId && finishedAt && (
                <Text type="supporting" color="secondary"><DateText value={finishedAt} withTime /></Text>
              )}
              {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={tProvider("providers.common.openCheck2")} />}
            </InlineRow>
          </TightStack>
        );
      },
    },
  ];

  const columns: TableColumn<DigitalOceanTestRow>[] = [
    {
      key: "test",
      header: tProvider("providers.common.test"),
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => {
        const count = resourceCountText(row);
        return (
          <TightStack>
            <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
            {count && <Text type="supporting" color="secondary">{count}</Text>}
          </TightStack>
        );
      },
    },
    {
      key: "result",
      header: tProvider("providers.common.result"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: resultCell,
    },
    {
      key: "checked",
      header: tProvider("providers.common.checked"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: checkedCell,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={tProvider("providers.digitalocean.digitaloceanTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
