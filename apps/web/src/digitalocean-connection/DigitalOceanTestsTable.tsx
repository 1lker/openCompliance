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
  const base = `${row.evaluatedCount} ${row.evaluatedCount === 1 ? "resource" : "resources"}`;
  if (row.failingCount && row.failingCount > 0) return `${base} · ${row.failingCount} failing`;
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
        <ActionLink isFlush href={evidenceHref(row.checkId)} label="Open check" />
      </TightStack>
    ) : running ? (
      <LifecycleText kind="connector_run" state="running" />
    ) : (
      <Text color="secondary">Not run yet</Text>
    )
  );

  const narrowColumns: TableColumn<DigitalOceanTestRow>[] = [
    {
      key: "test",
      header: "Test",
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
              {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label="Open check" />}
            </InlineRow>
          </TightStack>
        );
      },
    },
  ];

  const columns: TableColumn<DigitalOceanTestRow>[] = [
    {
      key: "test",
      header: "Test",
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
      header: "Result",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: resultCell,
    },
    {
      key: "checked",
      header: "Checked",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: checkedCell,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="DigitalOcean tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
