import type { components } from "../generated/schema";
import type { ConnectorScreenDefinition } from "./definition";
import { ScannerDetails, type ScannerRun } from "./scanner";

type Connection = components["schemas"]["TenableVmConnection"];
type Run = NonNullable<Connection["latestRun"]>;

const SCANNED_RULE_ID = "tenable-vm.assets-scanned";
const SLA_RULE_ID = "tenable-vm.critical-high-within-sla";

const DEPLOYMENTS: Record<NonNullable<Connection["deployment"]>, string> = {
  cloud: "Tenable cloud",
  fedcloud: "Tenable FedRAMP cloud",
};

function scannerRun(run: Run): ScannerRun {
  const { scanned, sla } = run;
  return {
    scannedUnread: scanned.coverage === "unknown",
    slaUnread: sla.coverage === "unknown",
    scannedReason: scanned.reason,
    slaReason: sla.reason,
    inScope: scanned.inScopeAssets,
    scannedRecent: scanned.recentlyScanned,
    stale: scanned.staleAssets,
    neverScanned: scanned.neverScanned,
    missingFromScanner: scanned.missingFromScanner,
    overdueCritical: sla.overdueCritical,
    overdueHigh: sla.overdueHigh,
    openCritical: sla.openCritical,
    openHigh: sla.openHigh,
    assets: scanned.assets.map((asset) => ({
      id: asset.id,
      name: asset.name,
      detail: asset.operatingSystems[0] ?? asset.assetTypes[0] ?? null,
      lastScanAt: asset.lastScanAt,
      scanStatus: asset.scanStatus,
      overdueCritical: asset.overdueCritical,
      overdueHigh: asset.overdueHigh,
      openCritical: asset.openCritical,
      openHigh: asset.openHigh,
    })),
    findings: sla.openFindings.filter((finding) => finding.severity === "critical" || finding.severity === "high"),
  };
}

function Details({ connection, run }: { connection: Connection; run: Run | null }) {
  const { parameters } = connection;
  return (
    <ScannerDetails
      provider="tenable_vm"
      noun="Asset"
      nouns="assets"
      scannedRuleId={SCANNED_RULE_ID}
      slaRuleId={SLA_RULE_ID}
      disconnected={connection.disconnected}
      parameters={{
        scanWindowDays: parameters.scanWindowDays,
        criticalDays: parameters.criticalDays,
        highDays: parameters.highDays,
        inScope: parameters.inScopeAssets,
      }}
      run={run ? scannerRun(run) : null}
    />
  );
}

export const tenableVmScreen: ConnectorScreenDefinition<Connection> = {
  provider: "tenable_vm",
  view: "tenable-vm",
  path: "/api/connectors/tenable-vm",
  tests: [
    { ruleId: SCANNED_RULE_ID, title: "In-scope assets recently scanned by Tenable VM" },
    { ruleId: SLA_RULE_ID, title: "Critical and high Tenable VM findings fixed within deadline" },
  ],
  targetId: (connection) => connection.scopeId,
  accountFacts: (connection) => [
    { label: "Deployment", value: connection.deployment ? DEPLOYMENTS[connection.deployment] : "Not available" },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: ["permission", "permissions"],
    setupDescription:
      "Create a dedicated service user with the Basic role, Can View on All Assets and Can View on the in-scope scans, then generate its API keys. Never grant Scan Operator, Standard, Scan Manager or Administrator on the commercial cloud.",
    connectedDescription:
      "What the read-only API keys must be allowed to read, and whether the latest run was allowed under each one.",
    refusedAdvice:
      "The affected test records insufficient evidence until the API user holds the Basic role with Can View on All Assets and on the in-scope scans.",
  },
  consequence:
    "Scan coverage and fix-deadline checks cannot run, and Tenable VM findings do not reach the vulnerabilities register, until an administrator connects Tenable Vulnerability Management with read-only API keys.",
  runResult: (run, ruleId) => {
    const assessment = ruleId === SCANNED_RULE_ID ? run.scanned : ruleId === SLA_RULE_ID ? run.sla : null;
    if (!assessment) return null;
    const read = assessment.coverage !== "unknown";
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      checkId: ruleId === SCANNED_RULE_ID ? run.scannedCheckId : run.slaCheckId,
      summary: !read ? null
        : ruleId === SCANNED_RULE_ID
          ? run.scanned.inScopeAssets > 0 ? `${run.scanned.recentlyScanned} of ${run.scanned.inScopeAssets} assets scanned in the window` : null
          : `${run.sla.overdueCritical + run.sla.overdueHigh} past deadline of ${run.sla.openCritical + run.sla.openHigh} open critical and high`,
    };
  },
  failures: {
    secret_unreadable: {
      title: "The Tenable API key files could not be read",
      description: "Nothing was read. Check that the access key and secret key files on the server are readable regular files, then run again.",
    },
    credentials_refused: {
      title: "Tenable refused the API keys",
      description: "Nothing was read. The keys may have been regenerated or the user disabled: update the access key and secret key files, then run again.",
    },
    unavailable: {
      title: "Tenable VM could not be reached",
      description: "Nothing was read. Confirm this server can reach the Tenable API, then run again.",
    },
  },
  secretSetting: "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
  parameterNames: {
    scan_window_days: "Scan freshness window",
    scanWindowDays: "Scan freshness window",
    critical_days: "Days to fix a critical finding",
    criticalDays: "Days to fix a critical finding",
    high_days: "Days to fix a high finding",
    highDays: "Days to fix a high finding",
    in_scope_assets: "In-scope assets",
    inScopeAssets: "In-scope assets",
  },
  unsetParameterAdvice: "The test records insufficient evidence until it is set.",
  Details,
};
