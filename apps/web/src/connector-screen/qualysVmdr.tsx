import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import type { ConnectorScreenDefinition } from "./definition";
import { ScannerDetails, type ScannerRun } from "./scanner";

type Connection = components["schemas"]["QualysVmdrConnection"];
type Run = NonNullable<Connection["latestRun"]>;

const SCANNED_RULE_ID = "qualys-vmdr.hosts-scanned";
const SLA_RULE_ID = "qualys-vmdr.critical-high-within-sla";

function scannerRun(run: Run): ScannerRun {
  const { scanned, sla } = run;
  return {
    scannedUnread: scanned.coverage === "unknown",
    slaUnread: sla.coverage === "unknown",
    scannedReason: scanned.reason,
    slaReason: sla.reason,
    inScope: scanned.inScopeHosts,
    scannedRecent: scanned.scannedRecent,
    stale: scanned.staleScan,
    neverScanned: scanned.neverScanned,
    missingFromScanner: scanned.missingFromScanner,
    overdueCritical: sla.overdueCritical,
    overdueHigh: sla.overdueHigh,
    openCritical: sla.openCritical,
    openHigh: sla.openHigh,
    assets: scanned.hosts.map((host) => ({
      id: host.id,
      name: host.name,
      detail: host.ip ?? host.dns ?? host.os,
      lastScanAt: host.lastScanAt,
      scanStatus: host.scanStatus,
      overdueCritical: host.overdueCritical,
      overdueHigh: host.overdueHigh,
      openCritical: host.openCritical,
      openHigh: host.openHigh,
    })),
    findings: sla.openFindings.filter((finding) => finding.severity === "critical" || finding.severity === "high"),
  };
}

function Details({ connection, run }: { connection: Connection; run: Run | null }) {
  const { parameters } = connection;
  return (
    <ScannerDetails
      provider="qualys_vmdr"
      noun="Host"
      nouns="hosts"
      scannedRuleId={SCANNED_RULE_ID}
      slaRuleId={SLA_RULE_ID}
      disconnected={connection.disconnected}
      parameters={{
        scanWindowDays: parameters.scanWindowDays,
        criticalDays: parameters.criticalDays,
        highDays: parameters.highDays,
        inScope: parameters.inScopeHosts,
      }}
      run={run ? scannerRun(run) : null}
    />
  );
}

export const qualysVmdrScreen: ConnectorScreenDefinition<Connection> = {
  provider: "qualys_vmdr",
  view: "qualys-vmdr",
  path: "/api/connectors/qualys-vmdr",
  tests: [
    { ruleId: SCANNED_RULE_ID, title: "In-scope hosts recently scanned by Qualys VMDR" },
    { ruleId: SLA_RULE_ID, title: "Critical and high Qualys VMDR findings fixed within deadline" },
  ],
  targetId: (connection) => connection.scopeId,
  accountFacts: (connection) => [
    { label: "Platform", value: connection.platform ? <MachineText>{connection.platform}</MachineText> : "Not available" },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: ["permission", "permissions"],
    setupDescription:
      "Create a dedicated user with the Reader role and API access enabled, scoped to every in-scope asset group or tag. Never use Auditor, which cannot view scanned hosts, and never Scanner, Unit Manager or Manager.",
    connectedDescription:
      "What the Reader API user must be allowed to read, and whether the latest run was allowed under each one. Never use Auditor, Scanner, Unit Manager or Manager.",
    refusedAdvice:
      "Both tests record insufficient evidence until the API user holds the Reader role with API access. An Auditor user cannot view scanned hosts.",
  },
  consequence:
    "Scan coverage and fix-deadline checks cannot run, and Qualys VMDR findings do not reach the vulnerabilities register, until an administrator connects a Qualys platform with read-only Reader credentials.",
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
          ? run.scanned.inScopeHosts > 0 ? `${run.scanned.scannedRecent} of ${run.scanned.inScopeHosts} hosts scanned in the window` : null
          : `${run.sla.overdueCritical + run.sla.overdueHigh} past deadline of ${run.sla.openCritical + run.sla.openHigh} open critical and high`,
    };
  },
  failures: {
    secret_unreadable: {
      title: "The Qualys credential files could not be read",
      description: "Nothing was read. Check that the username and password files on the server are readable regular files, then run again.",
    },
    credentials_refused: {
      title: "Qualys refused the credentials",
      description: "Nothing was read. The API user may be disabled or its password changed: update the username and password files, then run again.",
    },
    unavailable: {
      title: "Qualys VMDR could not be reached",
      description: "Nothing was read. Confirm this server can reach the Qualys platform's API, then run again.",
    },
  },
  secretSetting: "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
  parameterNames: {
    scan_window_days: "Scan freshness window",
    scanWindowDays: "Scan freshness window",
    critical_days: "Days to fix a critical finding",
    criticalDays: "Days to fix a critical finding",
    high_days: "Days to fix a high finding",
    highDays: "Days to fix a high finding",
    in_scope_hosts: "In-scope hosts",
    inScopeHosts: "In-scope hosts",
  },
  unsetParameterAdvice: "The test records insufficient evidence until it is set.",
  Details,
};
