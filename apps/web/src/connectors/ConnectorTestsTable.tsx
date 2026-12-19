import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason } from "../test-catalog/transport";
import { useRowFindings } from "./rowFindings";
import { formatCount } from "../ui/format";
import { RelativeTime } from "../ui/DateText";
import { RegisterTable } from "../ui/layout";
import { CompactDate, CompactRow, CompactStatus, useStatusColumnWidth } from "../ui/layout/CompactRegister";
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

/** The row opens its evidence. A desktop title also links to the test in the catalog. */
export function ConnectorTestsTable<T extends ConnectorTestRow>({ label, rows, running, settingsNamed, reasonOf, runningFor, actions }: {
  label: string;
  actions?: (row: T) => ReactNode;
  rows: readonly T[];
  running: boolean;
  settingsNamed?: (ruleId: string) => boolean;
  reasonOf?: (row: T) => string | null;
  runningFor?: (ruleId: string) => boolean;
}) {
  const { t, i18n } = useTranslation("evidence-connectors");
  const findings = useRowFindings(rows);
  const status = (row: T) => row.status ?? "ready";
  const labels = new Set(rows.map((row) => [status(row), row.result, row.coverage].join("/")));
  const statusColumn = useStatusColumnWidth(CHECK_RESULT_COLUMN_WIDTH, [i18n.language, ...labels].join(","));
  const action = (row: T) => row.openRecords ? t("providers.emailDomains.dnsRecords") : t("providers.common.openCheck");
  const reason = (row: T) => status(row) !== "ready" || row.result !== "insufficient_evidence"
    ? null
    : reasonOf ? reasonOf(row) : defaultReason(row, settingsNamed?.(row.ruleId) ?? false);

  const resultCell = (row: T) => {
    if (status(row) === "loading") return <CompactStatus><CellPendingSkeleton /></CompactStatus>;
    if (status(row) === "unavailable" || row.result === null) {
      return <CompactStatus><Text color="secondary">{t("providers.common.notAvailable")}</Text></CompactStatus>;
    }
    return (
      <CompactStatus reason={reason(row)}>
        <TestResultCell result={row.result} coverage={row.coverage} />
      </CompactStatus>
    );
  };

  const checkedCell = (row: T, narrow = false) => {
    if (status(row) !== "ready") return null;
    if (!row.checkedAt) {
      if (running && (runningFor?.(row.ruleId) ?? true)) return <LifecycleText kind="connector_run" state="running" />;
      return !narrow && row.result !== "not_run" ? <Text color="secondary">{t("providers.common.notRunYet")}</Text> : null;
    }
    if (narrow || (!row.checkId && !row.openRecords)) return <CompactDate value={row.checkedAt} />;
    const destination = row.openRecords ? { onClick: row.openRecords } : { href: evidenceHref(row.checkId!) };
    return (
      <CompactDate value={row.checkedAt}>
        <Link {...destination} color="inherit" type="inherit" weight="normal">
          <RelativeTime value={row.checkedAt} isCompact />
          <VisuallyHidden>{` · ${action(row)}`}</VisuallyHidden>
        </Link>
      </CompactDate>
    );
  };

  const detail = (row: T) => {
    const failed = row.result === "failed";
    const finding = failed && row.checkId ? findings.get(row.checkId) : undefined;
    let summary = failed ? row.finding : row.summary;
    if (!summary && finding) {
      const countText = formatCount(finding.failing);
      const count = finding.total == null ? countText : t("connectors.of", { countText, total: formatCount(finding.total) });
      const items = new Intl.ListFormat(i18n.language).format(finding.itemLabels);
      summary = [count, items].filter(Boolean).join(" · ");
    }
    return [...(row.facts ?? []), summary === reason(row) ? null : summary].filter(Boolean).join(" · ");
  };

  const testCell = (row: T, narrow = false) => {
    const checkId = narrow || !row.checkedAt ? row.checkId : null;
    const destination = row.openRecords ? { onClick: row.openRecords }
      : { href: checkId ? evidenceHref(checkId) : testHref(row.ruleId) };
    return (
      <CompactRow
        title={(
          <Link {...destination} type="inherit" color="inherit" weight="medium" maxLines={narrow ? 2 : 1}
            aria-label={row.openRecords || checkId ? `${row.title} · ${action(row)}` : undefined}>
            {row.title}
          </Link>
        )}
        detail={detail(row)}
        actions={narrow && actions?.(row)}
        meta={narrow && <>{resultCell(row)}{checkedCell(row, true)}</>}
      />
    );
  };

  const narrowColumns: TableColumn<T>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => testCell(row, true),
  }];

  const columns: TableColumn<T>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => testCell(row),
    },
    { key: "result", header: <CompactStatus>{t("providers.common.result")}</CompactStatus>, width: pixel(statusColumn.width), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: pixel(CHECKED_COLUMN_WIDTH), align: "end", renderCell: (row) => checkedCell(row) },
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
      tableRef={statusColumn.tableRef}
      aria-label={label}
      data={rows}
      idKey={(row) => row.id ?? row.ruleId}
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
