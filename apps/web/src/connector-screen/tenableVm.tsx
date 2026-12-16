import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import type { components } from "../generated/schema";
import type { ConnectorScreenDefinition } from "./definition";
import { ScannerDetails, type ScannerRun } from "./scanner";

type Connection = components["schemas"]["TenableVmConnection"];
type Run = NonNullable<Connection["latestRun"]>;

const SCANNED_RULE_ID = "tenable-vm.assets-scanned";
const SLA_RULE_ID = "tenable-vm.critical-high-within-sla";

const DEPLOYMENTS: Record<NonNullable<Connection["deployment"]>, string> = {
  get cloud() { return translate("connections.tenableCloud"); },
  get fedcloud() { return translate("connections.tenableFed"); },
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
  const { t } = useTranslation("workspace-admin");
  const { parameters } = connection;
  return (
    <ScannerDetails
      provider="tenable_vm"
      noun={t("connections.asset")}
      nouns={t("connections.assets")}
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
    { ruleId: SCANNED_RULE_ID, get title() { return translate("connections.tenableScan"); } },
    { ruleId: SLA_RULE_ID, get title() { return translate("connections.tenableDeadline"); } },
  ],
  targetId: (connection) => connection.scopeId,
  accountFacts: (connection) => [
    { label: translate("connections.deployment"), value: connection.deployment ? DEPLOYMENTS[connection.deployment] : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.tenableSetup"); },
    get connectedDescription() { return translate("connections.tenableAccess"); },
    get refusedAdvice() { return translate("connections.tenableRefused"); },
  },
  get consequence() { return translate("connections.tenableRequired"); },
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
          ? run.scanned.inScopeAssets > 0 ? translate("connections.assetsSummary", { number: formatInlineCount(run.scanned.recentlyScanned), total: formatInlineCount(run.scanned.inScopeAssets) }) : null
          : translate("connections.lateSummary", {
            number: formatInlineCount(run.sla.overdueCritical + run.sla.overdueHigh),
            total: formatInlineCount(run.sla.openCritical + run.sla.openHigh),
          }),
    };
  },
  failures: {
    secret_unreadable: {
      get title() { return translate("connections.tenableKeys"); },
      get description() { return translate("connections.tenableKeysHint"); },
    },
    credentials_refused: {
      get title() { return translate("connections.tenableDenied"); },
      get description() { return translate("connections.tenableDeniedHint"); },
    },
    unavailable: {
      get title() { return translate("connections.tenableOffline"); },
      get description() { return translate("connections.tenableOfflineHint"); },
    },
  },
  secretSetting: "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
  parameterNames: {
    get scan_window_days() { return translate("connections.scanWindow"); },
    get scanWindowDays() { return translate("connections.scanWindow"); },
    get critical_days() { return translate("connections.criticalDays"); },
    get criticalDays() { return translate("connections.criticalDays"); },
    get high_days() { return translate("connections.highDays"); },
    get highDays() { return translate("connections.highDays"); },
    get in_scope_assets() { return translate("connections.scopeAssets"); },
    get inScopeAssets() { return translate("connections.scopeAssets"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
  Details,
};
