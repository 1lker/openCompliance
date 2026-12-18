import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { Trans, useTranslation } from "react-i18next";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import type { components } from "../generated/schema";
import { DateText } from "../ui/DateText";
import { InlineFacts, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { Text } from "@astryxdesign/core/Text";
import type { ConnectorScreenDefinition } from "./definition";
import { listText, NamedCell, Quiet, RunFigures, RunRegion } from "./parts";

type Connection = components["schemas"]["TailscaleConnection"];
type Device = components["schemas"]["TailscaleDeviceResult"];

const RULE_ID = "tailscale.device-key-expiry-enabled";
const SECRET_FILE = "OPEN_COMPLIANCE_TAILSCALE_CLIENT_SECRET_FILE";

function deviceName(device: Device): string {
  return device.hostname?.trim() || device.name?.trim() || translate("connections.tailscaleDeviceId", { id: device.deviceId });
}

const ORDER: Record<Device["standing"], number> = { expiry_off: 0, not_reported: 1, expires: 2, out_of_scope: 3 };

function DevicesTable({ devices }: { devices: readonly Device[] }) {
  const { t } = useTranslation("workspace-admin");
  // A key that never expires carries no meaningful expiry time, so only a device with key expiry on shows one.
  const expires = (device: Device) => (device.standing === "expires" && device.expires ? <DateText value={device.expires} /> : null);
  const seen = (device: Device) => (device.lastSeen ? <DateText value={device.lastSeen} withTime /> : <Quiet>{t("connections.never")}</Quiet>);
  const standing = (device: Device) => <LifecycleText kind="tailscale_key_expiry" state={device.standing} />;
  const columns: TableColumn<Device>[] = [
    {
      key: "deviceId", header: t("connections.tailscaleDevice"), width: proportional(1.5, { minWidth: 0 }),
      renderCell: (device) => <NamedCell name={deviceName(device)} id={device.hostname ? device.name : null} />,
    },
    { key: "user", header: t("connections.tailscaleAddedBy"), width: proportional(1.2, { minWidth: 0 }), renderCell: (device) => device.user ?? <Quiet>{t("connections.notReported")}</Quiet> },
    { key: "os", header: t("connections.system"), width: proportional(0.7, { minWidth: 0 }), renderCell: (device) => device.os ?? <Quiet>{t("connections.notReported")}</Quiet> },
    { key: "lastSeen", header: t("connections.lastSeen"), width: proportional(1.1, { minWidth: 0 }), renderCell: seen },
    { key: "expires", header: t("connections.tailscaleKeyExpires"), width: proportional(0.9, { minWidth: 0 }), renderCell: (device) => expires(device) ?? <Quiet>{t(device.standing === "expiry_off" ? "connections.never" : "connections.notReported")}</Quiet> },
    { key: "standing", header: t("connections.tailscaleKeyExpiry"), width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];
  const narrowColumns: TableColumn<Device>[] = [{
    key: "deviceId", header: t("connections.tailscaleDevice"), width: proportional(1),
    renderCell: (device) => (
      <TightStack>
        <Text weight="semibold">{deviceName(device)}</Text>
        <InlineFacts
          items={[
            device.hostname && device.name ? <MachineText type="supporting" color="secondary">{device.name}</MachineText> : null,
            device.user,
            device.os,
            device.lastSeen ? <Trans ns="workspace-admin" i18nKey="connections.seenDate" components={{ date: <DateText value={device.lastSeen} withTime /> }} /> : t("connections.neverSeen"),
          ]}
        />
        {standing(device)}
      </TightStack>
    ),
  }];
  return (
    <RegisterTable kind="log" aria-label={t("connections.tailscaleDevices")} data={devices} idKey="deviceId" columns={columns} narrowColumns={narrowColumns} />
  );
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  const devices = (assessment?.devices ?? [])
    .filter((device) => device.standing !== "out_of_scope")
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || deviceName(a).localeCompare(deviceName(b), "en"));
  const unread = assessment !== null && assessment.coverage === "unknown";
  return (
    <RunRegion
      provider="tailscale"
      title={t("connections.tailscaleDevicesTitle")}
      ruleId={RULE_ID}
      hasRun={assessment !== null}
      disconnected={connection.disconnected}
      parameters={[
        { label: t("connections.tailscaleExcluded"), value: listText(connection.parameters.excludedOperatingSystems) },
      ]}
    >
      {assessment && (unread ? (
        <Quiet>{assessment.reason.trim() || t("connections.tailscaleDevicesFailed")}</Quiet>
      ) : (
        <>
          <RunFigures
            label={t("connections.tailscaleKeyExpiryLatest")}
            figures={[
              { label: t("connections.tailscaleExpiring"), value: assessment.expiring, of: assessment.inScope, unit: t("connections.tailscaleDeviceUnit"), bar: true, always: true },
              { label: t("connections.tailscaleNotExpiring"), value: assessment.notExpiring },
              { label: t("connections.undecided"), value: assessment.undecided },
            ]}
          />
          {devices.length > 0 ? <DevicesTable devices={devices} /> : <Quiet>{t("connections.tailscaleNoDevices")}</Quiet>}
        </>
      ))}
    </RunRegion>
  );
}

export const tailscaleScreen: ConnectorScreenDefinition<Connection> = {
  provider: "tailscale",
  view: "tailscale",
  path: "/api/connectors/tailscale",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.tailscaleRule" }],
  targetId: (connection) => connection.scopeId,
  accountFacts: (connection) => [
    { label: translate("connections.tailscaleTailnet"), value: connection.scopeId ? <MachineText>{connection.scopeId}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.tailscaleSetup"); },
    get connectedDescription() { return translate("connections.tailscaleAccess"); },
    get refusedAdvice() { return translate("connections.tailscaleRefused"); },
  },
  get consequence() { return translate("connections.tailscaleRequired"); },
  runResult: (run, ruleId) => {
    if (ruleId !== RULE_ID) return null;
    const { assessment } = run;
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      checkId: run.checkId,
      summary: assessment.coverage !== "unknown" && assessment.inScope > 0
        ? translate("connections.tailscaleExpiringSummary", { number: formatInlineCount(assessment.expiring), total: formatInlineCount(assessment.inScope) })
        : null,
    };
  },
  failures: {
    secret_unreadable: {
      get title() { return translate("connections.tailscaleSecretUnreadable"); },
      get description() { return translate("connections.tailscaleSecretHint"); },
    },
    token_refused: {
      get title() { return translate("connections.tailscaleDenied"); },
      get description() { return translate("connections.tailscaleDeniedHint"); },
    },
    unavailable: {
      get title() { return translate("connections.tailscaleOffline"); },
      get description() { return translate("connections.tailscaleOfflineHint"); },
    },
  },
  secretSetting: SECRET_FILE,
  parameterNames: {
    get excludedOperatingSystems() { return translate("connections.tailscaleExcluded"); },
    get excluded_operating_systems() { return translate("connections.tailscaleExcluded"); },
  },
  unsetParameterAdvice: "",
  Details,
};
