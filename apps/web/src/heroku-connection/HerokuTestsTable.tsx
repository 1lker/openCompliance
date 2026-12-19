import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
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
  return (
    <ConnectorTestsTable
      label={t("providers.heroku.herokuTests")}
      running={running}
      rows={rows.map((row) => ({
        ruleId: row.ruleId,
        title: row.title,
        result: row.result?.outcome ?? "not_run",
        summary: row.result?.description,
        checkedAt: row.result ? finishedAt : null,
        checkId: row.result?.checkId ?? null,
      }))}
    />
  );
}
