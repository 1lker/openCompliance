import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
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
  const { t } = useTranslation("workspace-admin");
  const { parameters } = connection;
  return (
    <ScannerDetails
      provider="qualys_vmdr"
      noun={t("connections.host")}
      nouns={t("connections.hosts")}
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
    { ruleId: SCANNED_RULE_ID, get title() { return translate("connections.qualysScan"); } },
    { ruleId: SLA_RULE_ID, get title() { return translate("connections.qualysDeadline"); } },
  ],
  targetId: (connection) => connection.scopeId,
  accountFacts: (connection) => [
    { label: translate("connections.platform"), value: connection.platform ? <MachineText>{connection.platform}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.qualysSetup"); },
    get connectedDescription() { return translate("connections.qualysAccess"); },
    get refusedAdvice() { return translate("connections.qualysRefused"); },
  },
  get consequence() { return translate("connections.qualysRequired"); },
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
          ? run.scanned.inScopeHosts > 0 ? translate("connections.hostsSummary", { number: formatInlineCount(run.scanned.scannedRecent), total: formatInlineCount(run.scanned.inScopeHosts) }) : null
          : translate("connections.lateSummary", {
            number: formatInlineCount(run.sla.overdueCritical + run.sla.overdueHigh),
            total: formatInlineCount(run.sla.openCritical + run.sla.openHigh),
          }),
    };
  },
  failures: {
    secret_unreadable: {
      get title() { return translate("connections.qualysFiles"); },
      get description() { return translate("connections.qualysFilesHint"); },
    },
    credentials_refused: {
      get title() { return translate("connections.qualysDenied"); },
      get description() { return translate("connections.qualysDeniedHint"); },
    },
    unavailable: {
      get title() { return translate("connections.qualysOffline"); },
      get description() { return translate("connections.qualysOfflineHint"); },
    },
  },
  secretSetting: "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
  parameterNames: {
    get scan_window_days() { return translate("connections.scanWindow"); },
    get scanWindowDays() { return translate("connections.scanWindow"); },
    get critical_days() { return translate("connections.criticalDays"); },
    get criticalDays() { return translate("connections.criticalDays"); },
    get high_days() { return translate("connections.highDays"); },
    get highDays() { return translate("connections.highDays"); },
    get in_scope_hosts() { return translate("connections.scopeHosts"); },
    get inScopeHosts() { return translate("connections.scopeHosts"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
  Details,
};
