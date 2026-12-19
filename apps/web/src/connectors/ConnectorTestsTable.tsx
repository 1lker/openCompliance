import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason } from "../test-catalog/transport";
import { useRowFindings } from "../evidence/FailingFinding";
import { Link } from "@astryxdesign/core/Link";
import { CompactTestCell } from "../ui/layout/CompactTestCell";
import { ITEM_FINDING_VIEWS } from "./providerDisplay";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { RelativeTime } from "../ui/DateText";
import { InlineFacts, InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, type CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { TestResultCell } from "../ui/status/TestResultCell";

/** Register width for a compact relative timestamp, including cell padding. */
export const CHECKED_COLUMN_WIDTH = 104;

/** Space for the existing email-domain row menu. */
const ACTIONS_COLUMN_WIDTH = 56;

/** What a connector's own page knows about one of its tests. */
export type ConnectorTestRow = {
  /** Domain results repeat the same rule for each domain. */
  id?: string;
  ruleId: string;
  finding?: string;
  openRecords?: () => void;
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
export function ConnectorTestsTable<T extends ConnectorTestRow>({ label, rows, running, settingsNamed, reasonOf, runningFor, renderTitle, actions }: {
  label: string;
  renderTitle?: (row: T) => ReactNode;
  actions?: (row: T) => ReactNode;
  rows: readonly T[];
  running: boolean;
  settingsNamed?: (ruleId: string) => boolean;
  reasonOf?: (row: T) => string | null;
  runningFor?: (ruleId: string) => boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { access, view } = useWorkspaceRoute();
  const compact = ITEM_FINDING_VIEWS.has(view);
  const findings = useRowFindings(compact ? access : undefined, rows.map((row) =>
    row.result === "failed" || row.result === "insufficient_evidence" ? row.checkId : null));
  const status = (row: T) => row.status ?? "ready";

  const resultCell = (row: T) => {
    if (status(row) === "loading") return <CellPendingSkeleton />;
    if (status(row) === "unavailable" || row.result === null) return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    return <InlineRow vAlign="start" wrap="nowrap"><TestResultCell result={row.result} coverage={row.coverage} /></InlineRow>;
  };

  const checkedTime = (row: T) => (
    status(row) !== "ready"
      ? null
      : row.checkedAt
        ? <RelativeTime value={row.checkedAt} isCompact />
        : running && (runningFor?.(row.ruleId) ?? true)
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  // The date opens the check it recorded, so the row stays one line.
  const checkedCell = (row: T) => {
    if (status(row) === "loading") return <CellPendingSkeleton />;
    if (status(row) === "unavailable") return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    if (row.checkedAt && (row.checkId || row.openRecords)) {
      const content = (
        <>
          <Text type="supporting" color="inherit" hasTabularNumbers>{checkedTime(row)}</Text>
          <VisuallyHidden>{` · ${t("providers.common.openCheck")}`}</VisuallyHidden>
        </>
      );
      return row.checkId
        ? <TextLink href={evidenceHref(row.checkId)}>{content}</TextLink>
        : <TextLink onClick={row.openRecords}>{content}</TextLink>;
    }
    if (row.checkId) return <ActionLink isFlush href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />;
    return checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>;
  };

  const testCell = (row: T, narrow = false) => {
    const title = renderTitle ? renderTitle(row) : <Link href={testHref(row.ruleId)} color="inherit">{row.title}</Link>;
    const failed = status(row) === "ready" && row.result === "failed";
    const reason = status(row) !== "ready" || row.result !== "insufficient_evidence"
      ? null
      : reasonOf ? reasonOf(row) : defaultReason(row, settingsNamed?.(row.ruleId) ?? false);
    if (compact) {
      const finding = row.checkId ? findings.get(row.checkId) : undefined;
      const facts = [...(row.facts ?? []), reason, failed ? null : row.summary].filter(Boolean).join(" · ");
      const detail = finding ? [finding.sentence, finding.more].filter(Boolean).join(" ") : undefined;
      return (
        <CompactTestCell
          title={title}
          titleText={[row.title, facts].filter(Boolean).join(" · ")}
          fact={finding?.compact ?? row.finding}
          detail={detail}
          more={finding?.more && row.checkId && <TextLink href={evidenceHref(row.checkId)}>{finding.more}</TextLink>}
          result={narrow ? resultCell(row) : undefined}
          checked={narrow ? checkedCell(row) : undefined}
        />
      );
    }
    const summary = failed || row.summary === reason ? null : row.summary;
    const facts = [...(row.facts ?? []), summary, reason, narrow ? checkedTime(row) : null];
    return (
      <TightStack>
        {narrow && actions ? (
          <InlineRow justify="between" vAlign="start" wrap="nowrap" fill="start">{title}{actions(row)}</InlineRow>
        ) : narrow ? title : <Text maxLines={1}>{title}</Text>}
        {failed && row.finding && <Text color="secondary" maxLines={2}>{row.finding}</Text>}
        {facts.some(Boolean) && <InlineFacts items={facts} />}
      </TightStack>
    );
  };

  const narrowColumns: TableColumn<T>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => compact ? testCell(row, true) : (
      <TightStack>
        {testCell(row, true)}
        <InlineRow>
          {resultCell(row)}
          {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
          {row.openRecords && <ActionLink onClick={row.openRecords} label={t("providers.common.openCheck")} />}
        </InlineRow>
      </TightStack>
    ),
  }];

  const columns: TableColumn<T>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => testCell(row),
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: pixel(CHECKED_COLUMN_WIDTH), align: "end", renderCell: checkedCell },
  ];

  if (actions) {
    columns.push({
      key: "actions",
      header: <VisuallyHidden>{t("providers.common.actions")}</VisuallyHidden>,
      width: pixel(ACTIONS_COLUMN_WIDTH),
      align: "end",
      renderCell: actions,
    });
  }

  return (
    <RegisterTable
      kind="log"
      verticalAlign={compact ? "top" : undefined}
      textOverflow={compact ? "truncate" : undefined}
      aria-label={label}
      data={rows}
      idKey={(row) => row.id ?? row.ruleId}
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
