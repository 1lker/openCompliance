import { useTranslation } from "react-i18next";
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
  const { t } = useTranslation("evidence-connectors");
  const resultCell = (row: KnowBe4TestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable" || row.result === null) return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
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
    if (row.status === "unavailable") return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>;
  };

  const narrowColumns: TableColumn<KnowBe4TestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {(row.summary || time) && <InlineFacts items={[row.summary, time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<KnowBe4TestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.summary && <Text type="supporting" color="secondary">{row.summary}</Text>}
        </TightStack>
      ),
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.knowbe4.knowbe4Tests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
