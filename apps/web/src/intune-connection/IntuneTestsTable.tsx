import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineFacts, InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { EntryPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { IntuneTestRow } from "./intuneMeta";

export default function IntuneTestsTable({ rows, running }: {
  rows: readonly IntuneTestRow[];
  running: boolean;
}) {
  const resultCell = (row: IntuneTestRow) => {
    if (row.status === "loading") {
      return <EntryPendingSkeleton label="" />;
    }
    if (row.status === "unavailable" || row.result === null) {
      return <Text color="secondary">Not available</Text>;
    }
    return (
      <TightStack>
        <CheckResultBadge result={row.result} />
        {row.coverage && (
          <CoverageText
            coverage={row.coverage}
            detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons) : undefined}
          />
        )}
      </TightStack>
    );
  };

  const scopeCell = (row: IntuneTestRow) => {
    if (row.status === "loading") return <EntryPendingSkeleton label="" />;
    if (!row.scopeSummary) return <Text color="secondary">—</Text>;
    return (
      <TightStack>
        <Text>{row.scopeSummary}</Text>
        {row.scopeDetail && <Text type="supporting" color="secondary">{row.scopeDetail}</Text>}
      </TightStack>
    );
  };

  const checkedTime = (row: IntuneTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  const checkedCell = (row: IntuneTestRow) => {
    if (row.status === "loading") return <EntryPendingSkeleton label="" />;
    if (row.status === "unavailable") return <Text color="secondary">Not available</Text>;
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>;
  };

  const narrowColumns: TableColumn<IntuneTestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
        <InlineFacts items={[row.scopeSummary, checkedTime(row)]} />
        <InlineRow>
          {resultCell(row)}
          {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
        </InlineRow>
      </TightStack>
    ),
  }];

  const columns: TableColumn<IntuneTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>,
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "scope", header: "Scope", width: proportional(1.1, { minWidth: 0 }), renderCell: scopeCell },
    { key: "checked", header: "Latest check", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Microsoft Intune tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
