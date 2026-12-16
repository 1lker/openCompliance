import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineFacts, InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { KnowBe4TestRow } from "./knowbe4Meta";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

export default function KnowBe4TestsTable({ rows, running }: {
  rows: readonly KnowBe4TestRow[];
  running: boolean;
}) {
  const resultCell = (row: KnowBe4TestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable" || row.result === null) return <Text color="secondary">Not available</Text>;
    return (
      <TightStack>
        <CheckResultBadge result={row.result} />
        {row.coverage && (
          <CoverageText
            coverage={row.coverage}
            detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons, row.unsetSettings) : undefined}
          />
        )}
      </TightStack>
    );
  };

  const checkedTime = (row: KnowBe4TestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  const checkedCell = (row: KnowBe4TestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable") return <Text color="secondary">Not available</Text>;
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label="Open check" />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>;
  };

  const narrowColumns: TableColumn<KnowBe4TestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {(row.summary || time) && <InlineFacts items={[row.summary, time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label="Open check" />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<KnowBe4TestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.summary && <Text type="supporting" color="secondary">{row.summary}</Text>}
        </TightStack>
      ),
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="KnowBe4 tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
