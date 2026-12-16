import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ConnectorProvider } from "../connectors/transport";
import { DateText } from "../ui/DateText";
import { InlineFacts, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { LifecycleText } from "../ui/status/LifecycleText";
import { workspaceHref } from "../routes/paths";
import { daysText, NamedCell, plural, Quiet, RunFigures, RunRegion } from "./parts";

/** One scanned host or asset, in the words both vulnerability scanners share. */
export type ScannerAsset = {
  id: string;
  name: string;
  /** Its address or operating system, whichever the scanner gives. */
  detail: string | null;
  lastScanAt: string | null;
  scanStatus: "recent" | "stale" | "never_scanned" | "missing_from_scanner" | "not_decided";
  overdueCritical: number;
  overdueHigh: number;
  openCritical: number;
  openHigh: number;
};

export type ScannerFinding = {
  externalKey: string;
  title: string;
  identifier: string;
  assetName: string;
  severity: "critical" | "high" | "medium" | "low";
  status: "past_deadline" | "missing_first_found" | "deadline_unset" | "within_deadline" | "accepted" | "false_positive";
  ageDays: number | null;
  deadlineDays: number | null;
};

export type ScannerRun = {
  scannedUnread: boolean;
  slaUnread: boolean;
  scannedReason: string;
  slaReason: string;
  inScope: number;
  scannedRecent: number;
  stale: number;
  neverScanned: number;
  missingFromScanner: number;
  overdueCritical: number;
  overdueHigh: number;
  openCritical: number;
  openHigh: number;
  assets: readonly ScannerAsset[];
  findings: readonly ScannerFinding[];
};

export type ScannerParameters = {
  scanWindowDays: number | null;
  criticalDays: number | null;
  highDays: number | null;
  inScope: readonly string[];
};

const SCAN_ORDER: Record<ScannerAsset["scanStatus"], number> = {
  missing_from_scanner: 0, never_scanned: 1, stale: 2, not_decided: 3, recent: 4,
};
const FINDING_ORDER: Record<ScannerFinding["status"], number> = {
  past_deadline: 0, missing_first_found: 1, deadline_unset: 2, within_deadline: 3, accepted: 4, false_positive: 5,
};
const SEVERITY_ORDER: Record<ScannerFinding["severity"], number> = { critical: 0, high: 1, medium: 2, low: 3 };
const SEVERITY_LABELS: Record<ScannerFinding["severity"], string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low",
};

function overdueText(asset: ScannerAsset): string | null {
  const parts = [
    asset.overdueCritical > 0 ? `${asset.overdueCritical} critical` : null,
    asset.overdueHigh > 0 ? `${asset.overdueHigh} high` : null,
  ].filter(Boolean);
  return parts.length > 0 ? parts.join(", ") : null;
}

function openText(asset: ScannerAsset): string | null {
  const parts = [
    asset.openCritical > 0 ? `${asset.openCritical} critical` : null,
    asset.openHigh > 0 ? `${asset.openHigh} high` : null,
  ].filter(Boolean);
  return parts.length > 0 ? parts.join(", ") : null;
}

/** `2 open, 1 past deadline`: the critical and high findings of one asset in a single cell. */
function findingsText(asset: ScannerAsset): string | null {
  const open = asset.openCritical + asset.openHigh;
  const overdue = asset.overdueCritical + asset.overdueHigh;
  if (open === 0 && overdue === 0) return null;
  return overdue > 0 ? `${Math.max(open, overdue)} open, ${overdue} past deadline` : `${open} open`;
}

function AssetsTable({ label, noun, assets }: { label: string; noun: string; assets: readonly ScannerAsset[] }) {
  const scanned = (asset: ScannerAsset) => (asset.lastScanAt ? <DateText value={asset.lastScanAt} withTime /> : null);
  const status = (asset: ScannerAsset) => <LifecycleText kind="scanner_asset" state={asset.scanStatus} />;
  const columns: TableColumn<ScannerAsset>[] = [
    { key: "id", header: noun, width: proportional(1.6, { minWidth: 0 }), renderCell: (asset) => <NamedCell name={asset.name} id={asset.detail} /> },
    { key: "lastScanAt", header: "Last scan", width: proportional(1.1, { minWidth: 0 }), renderCell: (asset) => scanned(asset) ?? <Quiet>Never</Quiet> },
    { key: "open", header: "Critical and high", width: proportional(1.3, { minWidth: 0 }), renderCell: (asset) => findingsText(asset) ?? <Quiet>None open</Quiet> },
    { key: "scanStatus", header: "Scan", width: proportional(1, { minWidth: 0 }), renderCell: status },
  ];
  const narrowColumns: TableColumn<ScannerAsset>[] = [{
    key: "id", header: noun, width: proportional(1),
    renderCell: (asset) => {
      const overdue = overdueText(asset);
      return (
        <TightStack>
          <Text weight="semibold">{asset.name}</Text>
          <InlineFacts
            items={[
              asset.detail ? <MachineText type="supporting" color="secondary">{asset.detail}</MachineText> : null,
              asset.lastScanAt ? <>Scanned <DateText value={asset.lastScanAt} withTime /></> : null,
              overdue ? `${overdue} past deadline` : null,
            ]}
          />
          {status(asset)}
        </TightStack>
      );
    },
  }];
  return <RegisterTable kind="log" aria-label={label} data={assets} idKey="id" columns={columns} narrowColumns={narrowColumns} />;
}

function FindingsTable({ label, noun, findings }: { label: string; noun: string; findings: readonly ScannerFinding[] }) {
  const age = (finding: ScannerFinding) => (
    finding.ageDays === null ? null
      : finding.deadlineDays === null ? daysText(finding.ageDays)
        : `${daysText(finding.ageDays)} of ${finding.deadlineDays} allowed`
  );
  const status = (finding: ScannerFinding) => <LifecycleText kind="scanner_finding" state={finding.status} />;
  const columns: TableColumn<ScannerFinding>[] = [
    {
      key: "externalKey", header: "Finding", width: proportional(2, { minWidth: 0 }),
      renderCell: (finding) => <NamedCell name={finding.title} id={finding.identifier} />,
    },
    { key: "assetName", header: noun, width: proportional(1.1, { minWidth: 0 }), renderCell: (finding) => finding.assetName },
    { key: "severity", header: "Severity", width: proportional(0.7, { minWidth: 0 }), renderCell: (finding) => SEVERITY_LABELS[finding.severity] },
    { key: "ageDays", header: "Open for", width: proportional(1.1, { minWidth: 0 }), renderCell: (finding) => age(finding) ?? <Quiet>Not known</Quiet> },
    { key: "status", header: "Deadline", width: proportional(1.1, { minWidth: 0 }), renderCell: status },
  ];
  const narrowColumns: TableColumn<ScannerFinding>[] = [{
    key: "externalKey", header: "Finding", width: proportional(1),
    renderCell: (finding) => (
      <TightStack>
        <Text weight="semibold">{finding.title}</Text>
        <InlineFacts items={[SEVERITY_LABELS[finding.severity], finding.assetName, age(finding)]} />
        {status(finding)}
      </TightStack>
    ),
  }];
  return <RegisterTable kind="log" aria-label={label} data={findings} idKey="externalKey" columns={columns} narrowColumns={narrowColumns} />;
}

/**
 * What a vulnerability scanner's latest run read, as its two tests ask it: which in-scope hosts were scanned inside
 * the window, and which critical and high findings are still open and how they stand against their deadline. Rows
 * that need someone come first. Every open finding also lands in the workspace's vulnerabilities register.
 */
export function ScannerDetails({
  provider, noun, nouns, scannedRuleId, slaRuleId, parameters, run, disconnected,
}: {
  provider: ConnectorProvider;
  /** `Host` / `hosts` for Qualys, `Asset` / `assets` for Tenable. */
  noun: string;
  nouns: string;
  scannedRuleId: string;
  slaRuleId: string;
  parameters: ScannerParameters;
  run: ScannerRun | null;
  disconnected: boolean;
}) {
  const assets = [...(run?.assets ?? [])].sort((a, b) => (
    SCAN_ORDER[a.scanStatus] - SCAN_ORDER[b.scanStatus]
      || (b.overdueCritical + b.overdueHigh) - (a.overdueCritical + a.overdueHigh)
      || a.name.localeCompare(b.name, "en")
  ));
  const findings = [...(run?.findings ?? [])].sort((a, b) => (
    FINDING_ORDER[a.status] - FINDING_ORDER[b.status]
      || SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
      || (b.ageDays ?? -1) - (a.ageDays ?? -1)
  ));
  const scopeText = parameters.inScope.length > 0
    ? plural(parameters.inScope.length, `listed ${noun.toLowerCase()}`, `listed ${nouns}`)
    : `Every ${noun.toLowerCase()} the scanner reports`;
  return (
    <>
      <RunRegion
        provider={provider}
        title={`Scanned ${nouns}`}
        ruleId={scannedRuleId}
        hasRun={run !== null}
        disconnected={disconnected}
        parameters={[
          { label: "Scan freshness window", value: daysText(parameters.scanWindowDays) },
          { label: `In-scope ${nouns}`, value: scopeText },
        ]}
      >
        {run && (run.scannedUnread ? (
          <Quiet>{run.scannedReason.trim() || `${noun}s could not be read in the latest run.`}</Quiet>
        ) : (
          <>
            <RunFigures
              label="Scan coverage in the latest run"
              figures={[
                { label: "Scanned in the window", value: run.scannedRecent, of: run.inScope, unit: nouns, bar: true, always: true },
                { label: "Scan stale", value: run.stale },
                { label: "Never scanned", value: run.neverScanned },
                { label: "Not in scanner", value: run.missingFromScanner },
              ]}
            />
            {assets.length > 0
              ? <AssetsTable label={`Scanned ${nouns}`} noun={noun} assets={assets} />
              : <Quiet>No {nouns} in scope in the latest run.</Quiet>}
          </>
        ))}
      </RunRegion>
      <RunRegion
        provider={provider}
        title="Open critical and high findings"
        ruleId={slaRuleId}
        hasRun={run !== null}
        disconnected={disconnected}
        parameters={[
          { label: "Days to fix a critical finding", value: daysText(parameters.criticalDays) },
          { label: "Days to fix a high finding", value: daysText(parameters.highDays) },
        ]}
      >
        {run && (run.slaUnread ? (
          <Quiet>{run.slaReason.trim() || "Findings could not be read in the latest run."}</Quiet>
        ) : (
          <>
            <RunFigures
              label="Findings against their deadline in the latest run"
              figures={[
                { label: "Critical past deadline", value: run.overdueCritical, of: run.openCritical, unit: "open", always: run.openCritical > 0 },
                { label: "High past deadline", value: run.overdueHigh, of: run.openHigh, unit: "open", always: run.openHigh > 0 },
              ]}
            />
            {findings.length > 0
              ? <FindingsTable label="Open critical and high findings" noun={noun} findings={findings} />
              : <Quiet>No open critical or high findings in the latest run.</Quiet>}
            <ActionLink isFlush href={workspaceHref("vulnerabilities")} label="Open vulnerabilities" />
          </>
        ))}
      </RunRegion>
    </>
  );
}
