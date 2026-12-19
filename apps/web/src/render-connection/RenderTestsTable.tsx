import { useTranslation } from "react-i18next";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { TestResultCell } from "../ui/status/TestResultCell";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { RenderTestRow } from "./rules";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

/** Compact log table of all Render tests, stacking cleanly into one column below 640 px. */
export function RenderTestsTable({
  rows,
  finishedAt,
  running,
}: {
  rows: readonly RenderTestRow[];
  finishedAt: string | null;
  running: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  // Why the result is short of decided, under the test's title (one chip in the result column).
  const reasonLine = (row: RenderTestRow) => {
    const reason = row.coverageReasons.length > 0 ? reasonText(row.coverageReasons) : undefined;
    return reason ? <Text type="supporting" color="secondary">{reason}</Text> : null;
  };

  const resultCell = (row: RenderTestRow) => (
    <TestResultCell result={row.outcome} coverage={row.coverage} />
  );

  const checkedTime = (row: RenderTestRow) => (
    row.checkId && finishedAt
      ? <DateText value={finishedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );

  const checkedCell = (row: RenderTestRow) => (
    row.checkId && finishedAt ? (
      <TextLink href={evidenceHref(row.checkId)}><DateText value={finishedAt} withTime /><VisuallyHidden>{` · ${t("providers.common.openCheck")}`}</VisuallyHidden></TextLink>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
  );

  const narrowColumns: TableColumn<RenderTestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.summary && <Text color="secondary">{row.summary}</Text>}
          {reasonLine(row)}
          <InlineRow>
            <TestResultCell result={row.outcome} coverage={row.coverage} />
            {time && <Text type="supporting" color="secondary">{time}</Text>}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<RenderTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2.3, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.summary && <Text color="secondary">{row.summary}</Text>}
          {reasonLine(row)}
        </TightStack>
      ),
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
      aria-label={t("providers.render.renderTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
