import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import { InlineFacts, InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, type CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { TestResultCell } from "../ui/status/TestResultCell";

/** What a connector's own page knows about one of its tests. */
export type ConnectorTestRow = {
  ruleId: string;
  title: string;
  summary?: string | null;
  /** Further facts under the title, before the summary (what the test runs on, its counts). */
  facts?: readonly (string | null)[];
  status?: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage?: Coverage | null;
  coverageReasons?: readonly CoverageReason[];
  unsetSettings?: readonly string[];
  overlappingSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

function defaultReason(row: ConnectorTestRow, settingsNamed: boolean): string | null {
  const reasons = (row.coverageReasons ?? []).filter(
    (reason) => !settingsNamed || (reason !== "setting_not_set" && reason !== "overlapping_settings"),
  );
  return reasons.length > 0 ? reasonText([...reasons], row.unsetSettings, row.overlappingSettings) : null;
}

/**
 * A connector page's tests, one line per test as in Linear (product owner, 18 Dec 2026): the title with its summary
 * and why the result is short of decided under it, one result chip (`TestResultCell`), and the date the test was
 * checked, which opens the check. A phone stacks the title, its facts and the result.
 *
 * `settingsNamed` says which tests' unset or overlapping settings the page's one notice already names, so their rows
 * do not say it again; `reasonOf` replaces the default reason for a connector that words its own; `runningFor` says
 * which tests the connector's own run decides, when some rows belong to another connector's run.
 */
export function ConnectorTestsTable<T extends ConnectorTestRow>({ label, rows, running, settingsNamed, reasonOf, runningFor }: {
  label: string;
  rows: readonly T[];
  running: boolean;
  settingsNamed?: (ruleId: string) => boolean;
  reasonOf?: (row: T) => string | null;
  runningFor?: (ruleId: string) => boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const status = (row: T) => row.status ?? "ready";

  const resultCell = (row: T) => {
    if (status(row) === "loading") return <CellPendingSkeleton />;
    if (status(row) === "unavailable" || row.result === null) return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    return <TestResultCell result={row.result} coverage={row.coverage} />;
  };

  const checkedTime = (row: T) => (
    status(row) !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running && (runningFor?.(row.ruleId) ?? true)
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  // The date opens the check it recorded, so the row stays one line.
  const checkedCell = (row: T) => {
    if (status(row) === "loading") return <CellPendingSkeleton />;
    if (status(row) === "unavailable") return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    if (row.checkedAt && row.checkId) {
      return (
        <TextLink href={evidenceHref(row.checkId)}>
          <DateText value={row.checkedAt} withTime />
          <VisuallyHidden>{` · ${t("providers.common.openCheck")}`}</VisuallyHidden>
        </TextLink>
      );
    }
    return checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>;
  };

  const subline = (row: T) => {
    const reason = status(row) !== "ready"
      ? null
      : reasonOf ? reasonOf(row) : defaultReason(row, settingsNamed?.(row.ruleId) ?? false);
    return [...(row.facts ?? []), row.summary, reason].filter((item): item is string => Boolean(item));
  };

  const narrowColumns: TableColumn<T>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      const facts = subline(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {(facts.length > 0 || time) && <InlineFacts items={[...facts, time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<T>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => {
        const facts = subline(row);
        return (
          <TightStack>
            <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
            {facts.length > 0 && <InlineFacts items={facts} />}
          </TightStack>
        );
      },
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={label}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
