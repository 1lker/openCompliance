import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { failingFinding } from "../evidence/checkFinding";
import { evidenceHref } from "../overview-workflow/workflowState";
import { gapSteps } from "../test-catalog/gapSteps";
import { DescriptionTip } from "../ui/DescriptionTip";
import { WrittenText } from "../ui/WrittenText";
import { enteredSettingsText, reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason } from "../test-catalog/transport";
import { useRowFindings } from "./rowFindings";
import { formatCount } from "../ui/format";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { DateText, RelativeTime } from "../ui/DateText";
import { ActionLink, RegisterTable, TightStack } from "../ui/layout";
import { CompactDate, CompactRow, CompactStatus, useCompactRegisterLayout } from "../ui/layout/CompactRegister";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, type CheckResult } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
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
  /** Settings a pass rests on that the source does not report. */
  enteredSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
  /** A visible coverage fact supplied by the source, even alongside an insufficient result. */
  explicitCoverage?: { detail?: string };
  /** Accessible name for a check link when many targets have the same action. */
  checkLabel?: string;
};

function defaultReason(row: ConnectorTestRow, settingsNamed: boolean): string | null {
  const reasons = (row.coverageReasons ?? []).filter(
    (reason) => !settingsNamed || (reason !== "setting_not_set" && reason !== "overlapping_settings"),
  );
  if (reasons.length > 0) return reasonText([...reasons], row.unsetSettings, row.overlappingSettings);
  return enteredSettingsText(row.enteredSettings) ?? null;
}

type TableLabels = {
  test: string;
  result: string;
  checked: string;
  unavailable: string;
  notRun: string;
  openCheck: string;
};

/** Keep each connector's visible columns, actions and timestamps in the shared register. */
export function ConnectorTestsTable<T extends ConnectorTestRow>({
  label, rows, running, settingsNamed, reasonOf, runningFor, actions, labels,
  relativeTime = false, detailColumn = "test", checkAction = "phone", showCheckExplanation = false,
}: {
  label: string;
  labels?: Partial<TableLabels>;
  actions?: (row: T) => ReactNode;
  rows: readonly T[];
  running: boolean;
  settingsNamed?: (ruleId: string) => boolean;
  reasonOf?: (row: T) => string | null;
  runningFor?: (ruleId: string) => boolean;
  relativeTime?: boolean;
  detailColumn?: "coverage" | "test" | "result";
  checkAction?: "always" | "phone" | "date";
  showCheckExplanation?: boolean;
}) {
  const { t, i18n } = useTranslation("evidence-connectors");
  const { t: tests } = useTranslation("security-operations");
  const findings = useRowFindings(rows);
  const status = (row: T) => row.status ?? "ready";
  const resultLabels = new Set(rows.map((row) => [status(row), row.result, row.coverage].join("/")));
  const { tableRef, statusWidth, hasActionSpace } = useCompactRegisterLayout(CHECK_RESULT_COLUMN_WIDTH, [i18n.language, ...resultLabels].join(","));
  const separateCheckAction = checkAction === "always" && hasActionSpace && rows.some((row) => row.checkId);
  const test = labels?.test ?? t("providers.common.test");
  const openCheck = labels?.openCheck ?? t("providers.common.openCheck");
  const unavailable = <Text color="secondary">{labels?.unavailable ?? t("providers.common.notAvailable")}</Text>;
  const reason = (row: T) => status(row) !== "ready" ? null
    : reasonOf ? reasonOf(row) : defaultReason(row, settingsNamed?.(row.ruleId) ?? false);

  const resultCell = (row: T) => {
    if (status(row) === "loading") return <CompactStatus><CellPendingSkeleton /></CompactStatus>;
    if (status(row) === "unavailable" || row.result === null) return <CompactStatus>{unavailable}</CompactStatus>;
    if (row.coverage && row.explicitCoverage) {
      return (
        <TightStack>
          <CompactStatus><TestResultCell result={row.result} /></CompactStatus>
          <CoverageText coverage={row.coverage} detail={row.explicitCoverage.detail} />
        </TightStack>
      );
    }
    return (
      <CompactStatus>
        <TestResultCell result={row.result} coverage={detailColumn === "coverage" ? null : row.coverage} />
      </CompactStatus>
    );
  };

  const coverageCell = (row: T) => row.coverage && <CoverageText coverage={row.coverage} />;
  const checkLink = (row: T) => row.checkId && (
    <ActionLink isFlush href={evidenceHref(row.checkId)} label={openCheck} aria-label={row.checkLabel} />
  );

  const checkedCell = (row: T, narrow = false) => {
    if (status(row) === "loading") return narrow ? null : <CellPendingSkeleton />;
    if (status(row) === "unavailable") return narrow ? null : unavailable;
    if (!row.checkedAt) {
      if (running && (runningFor?.(row.ruleId) ?? true)) return <LifecycleText kind="connector_run" state="running" />;
      if (row.result === "not_run") return null;
      return checkAction === "always" && row.checkId
        ? null : <Text color="secondary">{labels?.notRun ?? t("providers.common.notRunYet")}</Text>;
    }
    const time = relativeTime ? <RelativeTime value={row.checkedAt} isCompact /> : <DateText value={row.checkedAt} withTime />;
    const target = row.openRecords ? { onClick: row.openRecords } : row.checkId ? { href: evidenceHref(row.checkId) } : null;
    return (
      <CompactDate value={row.checkedAt}>
        {narrow && row.checkLabel && `${labels?.checked ?? t("providers.common.checked")} `}
        {target ? (
          <Link {...target} color="inherit" type="inherit" weight="normal">
            {time}
            <VisuallyHidden>{` · ${row.openRecords ? t("providers.emailDomains.dnsRecords") : openCheck}`}</VisuallyHidden>
          </Link>
        ) : time}
      </CompactDate>
    );
  };

  const findingFor = (row: T) => {
    const check = row.checkId ? findings.get(row.checkId) : undefined;
    const finding = check?.finding;
    if (!finding || row.finding) return row.finding;
    const { failing, total, itemLabels } = finding;
    const values = {
      failing: formatCount(failing),
      total: total == null ? undefined : formatCount(total),
      items: new Intl.ListFormat(i18n.language, { type: "unit" }).format(itemLabels),
    };
    const text = t(total == null ? "evidence.finding.rowFailed" : "evidence.finding.row", values);
    const remaining = failing - itemLabels.length;
    return remaining > 0 ? `${text} ${t("evidence.finding.more", { amount: formatCount(remaining) })}` : text;
  };

  const description = (row: T) => {
    if (!showCheckExplanation) return row.summary;
    const check = row.checkId ? findings.get(row.checkId) : undefined;
    const explanation = check?.explanation;
    const finding = check && explanation && failingFinding({ title: check.title, ...explanation });
    // Observations stay visible. Only the static rule belongs in the help button.
    return finding?.text ?? null;
  };

  const details = (row: T) => {
    const summary = description(row);
    const why = reason(row);
    return (
      <>
        {row.facts?.map((fact, index) => fact && <WrittenText key={index} type="supporting" color="secondary">{fact}</WrittenText>)}
        {summary && <WrittenText color="secondary">{summary}</WrittenText>}
        {why && <WrittenText color="secondary">{why}</WrittenText>}
      </>
    );
  };

  const guidance = (row: T) => {
    if (row.result !== "insufficient_evidence" || status(row) !== "ready") return null;
    const steps = new Set((row.coverageReasons ?? []).map((code) => gapSteps[code]).filter(Boolean));
    return [...steps].map((key) => <WrittenText key={key}>{tests(key)}</WrittenText>);
  };

  const testCell = (row: T, narrow = false) => (
    <CompactRow
      title={(
        <>
          <Link
            href={testHref(row.ruleId)}
            type="inherit"
            color="inherit"
            weight="medium"
            onClick={row.openRecords ? (event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              row.openRecords?.();
            } : undefined}
          >
            {row.title}
          </Link>
          {showCheckExplanation && row.summary && (
            <DescriptionTip title={row.title} description={`${t("evidence.rule")} · ${row.summary}`} opensBelow />
          )}
        </>
      )}
      detail={(
        <>
          {(narrow || detailColumn === "test") && details(row)}
          {guidance(row)}
        </>
      )}
      finding={findingFor(row)}
      actions={narrow && actions?.(row)}
      footer={narrow && row.checkId && checkAction !== "date" && (
        <>{checkedCell(row, true)}{checkLink(row)}</>
      )}
      meta={narrow && (
        <>
          {resultCell(row)}
          {detailColumn === "coverage" && coverageCell(row)}
          {(checkAction === "date" || !row.checkId) && checkedCell(row, true)}
        </>
      )}
    />
  );

  const narrowColumns: TableColumn<T>[] = [{
    key: "test", header: test, width: proportional(1), renderCell: (row) => testCell(row, true),
  }];
  const columns: TableColumn<T>[] = [
    { key: "test", header: test, width: proportional(2, { minWidth: 0 }), renderCell: (row) => testCell(row) },
    {
      key: "result",
      header: <CompactStatus>{labels?.result ?? t("providers.common.result")}</CompactStatus>,
      width: pixel(statusWidth),
      renderCell: (row) => <>{resultCell(row)}{detailColumn === "result" && details(row)}</>,
    },
  ];
  if (detailColumn === "coverage") {
    columns.push({
      key: "coverage", header: t("providers.common.coverage"), width: proportional(1.1, { minWidth: 0 }),
      renderCell: (row) => <>{coverageCell(row)}{details(row)}</>,
    });
  }
  columns.push({
    key: "checked",
    header: labels?.checked ?? t("providers.common.checked"),
    width: pixel(relativeTime ? CHECKED_COLUMN_WIDTH : CHECK_RESULT_COLUMN_WIDTH),
    align: relativeTime ? "end" : "start",
    renderCell: (row) => <>{checkedCell(row)}{checkAction === "always" && !separateCheckAction && checkLink(row)}</>,
  });
  if (separateCheckAction) {
    columns.push({
      key: "checkAction", header: t("providers.common.actions"), width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      align: "end", renderCell: checkLink,
    });
  }
  if (actions) {
    columns.push({
      key: "actions", header: <VisuallyHidden>{t("providers.common.actions")}</VisuallyHidden>,
      width: pixel(ACTIONS_COLUMN_WIDTH), align: "end", renderCell: actions,
    });
  }
  return (
    <RegisterTable
      kind="log"
      verticalAlign="top"
      tableRef={tableRef}
      aria-label={label}
      data={rows}
      idKey={(row) => row.id ?? row.ruleId}
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
