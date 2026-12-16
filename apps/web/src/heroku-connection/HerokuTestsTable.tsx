import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { HEROKU_TESTS } from "./rules";
import type { HerokuTestResult } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

type HerokuTestRow = {
  ruleId: string;
  title: string;
  result: HerokuTestResult | null;
};

export function buildHerokuTestRows(results: readonly HerokuTestResult[]): HerokuTestRow[] {
  const titles = new Map(HEROKU_TESTS.map((spec) => [spec.ruleId, spec.title]));
  const byId = new Map(results.map((result) => [result.ruleId, result]));
  const ids = [...new Set([...HEROKU_TESTS.map((spec) => spec.ruleId), ...results.map((result) => result.ruleId)])];
  return ids.map((ruleId) => ({
    ruleId,
    title: titles.get(ruleId) ?? ruleId,
    result: byId.get(ruleId) ?? null,
  }));
}

export function HerokuTestsTable({
  results,
  finishedAt,
  running,
}: {
  results: readonly HerokuTestResult[];
  finishedAt: string | null;
  running: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const rows = buildHerokuTestRows(results);

  const narrowColumns: TableColumn<HerokuTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(1),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.result && <Text color="secondary">{row.result.description}</Text>}
          <InlineRow>
            <CheckResultBadge result={(row.result?.outcome ?? "not_run") as CheckResult} />
            {row.result && finishedAt ? (
              <Text type="supporting" color="secondary"><DateText value={finishedAt} withTime /></Text>
            ) : running ? (
              <LifecycleText kind="connector_run" state="running" />
            ) : null}
            {row.result && <ActionLink href={evidenceHref(row.result.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      ),
    },
  ];

  const columns: TableColumn<HerokuTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.result && <Text color="secondary">{row.result.description}</Text>}
        </TightStack>
      ),
    },
    {
      key: "result",
      header: t("providers.common.result"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (row) => <CheckResultBadge result={(row.result?.outcome ?? "not_run") as CheckResult} />,
    },
    {
      key: "checked",
      header: t("providers.common.checked"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (row) => (
        row.result && finishedAt ? (
          <TightStack>
            <DateText value={finishedAt} withTime />
            <ActionLink isFlush href={evidenceHref(row.result.checkId)} label={t("providers.common.openCheck")} />
          </TightStack>
        ) : running ? (
          <LifecycleText kind="connector_run" state="running" />
        ) : (
          <Text color="secondary">{t("providers.common.notRunYet")}</Text>
        )
      ),
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.heroku.herokuTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
