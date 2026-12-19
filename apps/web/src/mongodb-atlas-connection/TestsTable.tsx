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
  const { t } = useTranslation("evidence-connectors");
  const rows = buildTestRows(latestRun);
  const finishedAt = latestRun?.finishedAt ?? null;

  // Why the result is short of decided, under the test's title (one chip in the result column).
  const reasonLine = (row: MongodbAtlasTestRow) => {
    const reason = row.coverageReasons.length > 0 ? reasonText(row.coverageReasons) : undefined;
    return reason ? <Text type="supporting" color="secondary">{reason}</Text> : null;
  };

  const resultCell = (row: MongodbAtlasTestRow) => (
    <TestResultCell result={row.outcome} coverage={row.coverage} />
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
      <TextLink href={evidenceHref(row.checkId)}><DateText value={finishedAt} withTime /><VisuallyHidden>{` · ${t("providers.common.openCheck")}`}</VisuallyHidden></TextLink>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
  );

  const narrowColumns: TableColumn<MongodbAtlasTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(1),
      renderCell: (row) => {
        const time = checkedTime(row);
        return (
          <TightStack>
            <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
            {reasonLine(row)}
            {row.summary && <Text color="secondary">{row.summary}</Text>}
            <InlineRow>
              {resultCell(row)}
              {time && <Text type="supporting" color="secondary">{time}</Text>}
              {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
            </InlineRow>
          </TightStack>
        );
      },
    },
  ];

  const columns: TableColumn<MongodbAtlasTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {reasonLine(row)}
          {row.summary && <Text color="secondary">{row.summary}</Text>}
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
      aria-label={t("providers.mongodbAtlas.mongodbAtlasTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
