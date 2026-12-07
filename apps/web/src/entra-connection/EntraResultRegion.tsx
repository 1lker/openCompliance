import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { EntraAccounts, EntraOtherHolders } from "./EntraAccounts";
import type { EntraConnection, EntraEvidence, EntraResult } from "./transport";

const coverageKinds: Record<EntraResult["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function partText({ satisfied, total }: EntraEvidence["capability"]) {
  if (total === 0) return "No account evaluated";
  return `${satisfied} of ${total} ${total === 1 ? "account" : "accounts"}`;
}

type TestRow = {
  ruleId: string;
  title: string;
  result: EntraResult | null;
};

function AccountCounts({ evidence }: { evidence: EntraEvidence }) {
  return (
    <Panel>
      <ConnectionFacts>
        <MetadataListItem label="MFA capable">{partText(evidence.capability)}</MetadataListItem>
        <MetadataListItem label="MFA enforced">{partText(evidence.enforcement)}</MetadataListItem>
      </ConnectionFacts>
    </Panel>
  );
}

/** The Tests table (DESIGN.md pattern 18) and the accounts and role holders the latest run read. */
export default function EntraResultRegion({ connection }: { connection: EntraConnection }) {
  const isNarrow = useIsNarrow();
  const { result } = connection;
  const running = connection.lastRun?.running ?? false;
  const rows: TestRow[] = [{ ruleId: connection.test.ruleId, title: connection.test.title, result }];

  const resultCell = (row: TestRow) => (
    row.result ? (
      <VStack gap={0.5}>
        <CheckResultBadge result={row.result.result} />
        <CoverageText
          coverage={coverageKinds[row.result.coverage]}
          detail={row.result.coverageReasons.length > 0 ? reasonText(row.result.coverageReasons) : undefined}
        />
      </VStack>
    ) : <CheckResultBadge result="not_run" />
  );

  const checkedTime = (row: TestRow) => (
    row.result
      ? <DateText value={row.result.checkedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );

  const checkedCell = (row: TestRow) => (
    row.result ? (
      <VStack gap={0.5}>
        <DateText value={row.result.checkedAt} withTime />
        <Link href={evidenceHref(row.result.checkId)} hasUnderline>Open check</Link>
      </VStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );

  const columns: TableColumn<TestRow>[] = isNarrow ? [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <VStack gap={1}>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <HStack gap={3} vAlign="center" wrap="wrap">
            {resultCell(row)}
            {row.result && <Link href={evidenceHref(row.result.checkId)} hasUnderline>Open check</Link>}
          </HStack>
        </VStack>
      );
    },
  }] : [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>,
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  const scheduleOn = connection.schedule?.enabled ?? false;
  return (
    <>
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={result === null
          ? running
            ? "The first run is in progress. The result appears here when it finishes."
            : scheduleOn
              ? "No result yet. The first scheduled run records a result for the tenant."
              : "No result yet. Run now, or enable the schedule, to record a result for the tenant."
          : "The latest result for the tenant. An account Microsoft could not read in full is insufficient evidence, not a pass."}
      >
        <Table aria-label="Microsoft Entra ID tests" data={rows} idKey="ruleId"
          density="compact" dividers="rows" hasHover verticalAlign="middle" columns={columns} />
      </Region>

      {result?.evidence && (
        <>
          <EntraAccounts
            accounts={result.evidence.accounts}
            lagHours={connection.registrationLagHours}
            summary={<AccountCounts evidence={result.evidence} />}
          />
          <EntraOtherHolders holders={result.evidence.otherHolders} />
        </>
      )}
    </>
  );
}
