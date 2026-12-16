import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { buildTestRows, type MongodbAtlasTestRow } from "./catalog";
import type { MongodbAtlasRun } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

export function TestsTable({
  latestRun,
  running,
}: {
  latestRun: MongodbAtlasRun | null;
  running: boolean;
}) {
  const rows = buildTestRows(latestRun);
  const finishedAt = latestRun?.finishedAt ?? null;

  const resultCell = (row: MongodbAtlasTestRow) => (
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

  const checkedTime = (row: MongodbAtlasTestRow) => (
    row.checkId && finishedAt
      ? <DateText value={finishedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );

  const checkedCell = (row: MongodbAtlasTestRow) => (
    row.checkId && finishedAt ? (
      <TightStack>
        <DateText value={finishedAt} withTime />
        <ActionLink isFlush href={evidenceHref(row.checkId)} label="Open check" />
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );

  const narrowColumns: TableColumn<MongodbAtlasTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (row) => {
        const time = checkedTime(row);
        return (
          <TightStack>
            <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
            {row.summary && <Text color="secondary">{row.summary}</Text>}
            <InlineRow>
              {resultCell(row)}
              {time && <Text type="supporting" color="secondary">{time}</Text>}
              {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label="Open check" />}
            </InlineRow>
          </TightStack>
        );
      },
    },
  ];

  const columns: TableColumn<MongodbAtlasTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.summary && <Text color="secondary">{row.summary}</Text>}
        </TightStack>
      ),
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
      aria-label="MongoDB Atlas tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
