import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { InlineFacts, Region, RegisterTable, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  ANTIMALWARE_POLICY_RULE_ID,
  DEFENDER_PROTECTION_RULE_ID,
  DEFENDER_TAMPER_RULE_ID,
  DISK_ENCRYPTION_RULE_ID,
  deviceDisplayName,
  deviceOsLabel,
  formatExcludedDevices,
  formatOwnerTypes,
  formatPlatforms,
  formatPolicyIds,
  formatSyncWindow,
} from "./intuneMeta";
import type {
  IntuneAllParameters,
  IntuneAntimalwareDeviceResult,
  IntuneDefenderDeviceResult,
  IntuneDefenderTamperDeviceResult,
  IntuneDiskEncryptionDeviceResult,
  IntuneRun,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

function deviceCell(device: {
  id: string;
  deviceName: string | null;
  serialNumber: string | null;
  operatingSystem: string | null;
  osVersion: string | null;
}) {
  const name = deviceDisplayName(device);
  const serial = device.deviceName?.trim() && device.serialNumber?.trim() && device.serialNumber.trim() !== name
    ? device.serialNumber.trim()
    : null;
  return (
    <TightStack>
      <Text weight="semibold">{name}</Text>
      <InlineFacts items={[deviceOsLabel(device), serial]} />
    </TightStack>
  );
}

function userCell(userPrincipalName: string | null) {
  return userPrincipalName
    ? <BreakAtSeparators value={userPrincipalName} />
    : <Text color="secondary">{connectorText("providers.common.notAssigned")}</Text>;
}

function DiskEncryptionDevicesTable({ devices }: { devices: readonly IntuneDiskEncryptionDeviceResult[] }) {
  const { t } = useTranslation("evidence-connectors");
  const synced = (item: IntuneDiskEncryptionDeviceResult) => (
    item.lastSyncDateTime ? <DateText value={item.lastSyncDateTime} withTime /> : <Text color="secondary">{t("providers.common.never")}</Text>
  );
  const standing = (item: IntuneDiskEncryptionDeviceResult) => (
    <LifecycleText kind="intune_disk_encryption" state={item.standing} />
  );
  const narrowColumns: TableColumn<IntuneDiskEncryptionDeviceResult>[] = [{
    key: "device",
    header: t("providers.common.device"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold">{deviceDisplayName(item)}</Text>
        <InlineFacts
          items={[
            deviceOsLabel(item),
            item.userPrincipalName ? <BreakAtSeparators value={item.userPrincipalName} /> : t("providers.common.notAssigned"),
            item.lastSyncDateTime ? <>{t("providers.common.lastSync")} <DateText value={item.lastSyncDateTime} withTime /></> : t("providers.common.neverSynced"),
          ]}
        />
        {standing(item)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<IntuneDiskEncryptionDeviceResult>[] = [
    { key: "device", header: t("providers.common.device"), width: proportional(1.3, { minWidth: 0 }), renderCell: deviceCell },
    { key: "user", header: t("providers.common.user"), width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => userCell(item.userPrincipalName) },
    { key: "time", header: t("providers.common.lastSync"), width: proportional(1.1, { minWidth: 0 }), renderCell: synced },
    { key: "standing", header: t("providers.common.encryption"), width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.intune.diskEncryptionDevices")}
      data={devices}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AntimalwareDevicesTable({ devices }: { devices: readonly IntuneAntimalwareDeviceResult[] }) {
  const { t } = useTranslation("evidence-connectors");
  const reportedAt = (item: IntuneAntimalwareDeviceResult) => item.lastReportedDateTime ?? item.lastSyncDateTime;
  const reported = (item: IntuneAntimalwareDeviceResult) => {
    const time = reportedAt(item);
    return time ? <DateText value={time} withTime /> : <Text color="secondary">{t("providers.common.never")}</Text>;
  };
  const standing = (item: IntuneAntimalwareDeviceResult) => (
    <LifecycleText
      kind="intune_antimalware"
      state={item.standing}
      detail={item.standing === "status_undecided" && item.policyStatus ? item.policyStatus : undefined}
    />
  );
  const narrowColumns: TableColumn<IntuneAntimalwareDeviceResult>[] = [{
    key: "device",
    header: t("providers.common.device"),
    width: proportional(1),
    renderCell: (item) => {
      const time = reportedAt(item);
      return (
        <TightStack>
          <Text weight="semibold">{deviceDisplayName(item)}</Text>
          <InlineFacts
            items={[
              deviceOsLabel(item),
              item.userPrincipalName ? <BreakAtSeparators value={item.userPrincipalName} /> : t("providers.common.notAssigned"),
              time ? <>{t("providers.common.reported")} <DateText value={time} withTime /></> : t("providers.common.neverReported"),
            ]}
          />
          {standing(item)}
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<IntuneAntimalwareDeviceResult>[] = [
    { key: "device", header: t("providers.common.device"), width: proportional(1.3, { minWidth: 0 }), renderCell: deviceCell },
    { key: "user", header: t("providers.common.user"), width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => userCell(item.userPrincipalName) },
    { key: "time", header: t("providers.intune.lastReported"), width: proportional(1.1, { minWidth: 0 }), renderCell: reported },
    { key: "standing", header: t("providers.intune.policyStatus"), width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.intune.antiMalwarePolicyDevices")}
      data={devices}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function DefenderDevicesTable({ devices }: { devices: readonly IntuneDefenderDeviceResult[] }) {
  const { t } = useTranslation("evidence-connectors");
  const reported = (item: IntuneDefenderDeviceResult) => (
    item.lastReportedDateTime ? <DateText value={item.lastReportedDateTime} withTime /> : <Text color="secondary">{t("providers.common.never")}</Text>
  );
  const standing = (item: IntuneDefenderDeviceResult) => (
    <LifecycleText kind="intune_defender" state={item.standing} />
  );
  const narrowColumns: TableColumn<IntuneDefenderDeviceResult>[] = [{
    key: "device",
    header: t("providers.common.device"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold">{deviceDisplayName(item)}</Text>
        <InlineFacts
          items={[
            deviceOsLabel(item),
            item.userPrincipalName ? <BreakAtSeparators value={item.userPrincipalName} /> : t("providers.common.notAssigned"),
            item.lastReportedDateTime ? <>{t("providers.common.reported")} <DateText value={item.lastReportedDateTime} withTime /></> : t("providers.common.neverReported"),
          ]}
        />
        {standing(item)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<IntuneDefenderDeviceResult>[] = [
    { key: "device", header: t("providers.common.device"), width: proportional(1.3, { minWidth: 0 }), renderCell: deviceCell },
    { key: "user", header: t("providers.common.user"), width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => userCell(item.userPrincipalName) },
    { key: "time", header: t("providers.intune.lastReported"), width: proportional(1.1, { minWidth: 0 }), renderCell: reported },
    { key: "standing", header: t("providers.intune.protection"), width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.intune.defenderProtectionDevices")}
      data={devices}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function DefenderTamperDevicesTable({ devices }: { devices: readonly IntuneDefenderTamperDeviceResult[] }) {
  const { t } = useTranslation("evidence-connectors");
  const reported = (item: IntuneDefenderTamperDeviceResult) => (
    <TightStack>
      {item.lastReportedDateTime
        ? <DateText value={item.lastReportedDateTime} withTime />
        : <Text color="secondary">{t("providers.common.never")}</Text>}
      <Text type="supporting" color="secondary">
        {item.lastSyncDateTime
          ? <>{t("providers.common.lastSync")} <DateText value={item.lastSyncDateTime} withTime /></>
          : t("providers.common.neverSynced")}
      </Text>
    </TightStack>
  );
  const standing = (item: IntuneDefenderTamperDeviceResult) => (
    <LifecycleText kind="intune_defender" state={item.standing} />
  );
  const narrowColumns: TableColumn<IntuneDefenderTamperDeviceResult>[] = [{
    key: "device",
    header: t("providers.common.device"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold">{deviceDisplayName(item)}</Text>
        <InlineFacts
          items={[
            deviceOsLabel(item),
            item.userPrincipalName ? <BreakAtSeparators value={item.userPrincipalName} /> : t("providers.common.notAssigned"),
            item.lastReportedDateTime ? <>{t("providers.common.reported")} <DateText value={item.lastReportedDateTime} withTime /></> : t("providers.common.neverReported"),
            item.lastSyncDateTime ? <>{t("providers.common.lastSync")} <DateText value={item.lastSyncDateTime} withTime /></> : t("providers.common.neverSynced"),
          ]}
        />
        {standing(item)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<IntuneDefenderTamperDeviceResult>[] = [
    { key: "device", header: t("providers.common.device"), width: proportional(1.3, { minWidth: 0 }), renderCell: deviceCell },
    { key: "user", header: t("providers.common.user"), width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => userCell(item.userPrincipalName) },
    { key: "time", header: t("providers.intune.lastReported"), width: proportional(1.1, { minWidth: 0 }), renderCell: reported },
    { key: "standing", header: t("providers.intune.tamperProtection"), width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.intune.defenderTamperProtectionDevices")}
      data={devices}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Per-rule resolved parameters (kept strictly separate per rule so divergent values are never flattened)
 * and compact local per-device standings from the latest run.
 */
export default function IntuneDevicesRegion({ parameters, run, runLabel, disconnected }: {
  parameters: IntuneAllParameters;
  run: IntuneRun | null;
  runLabel: string;
  disconnected: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  const {
    diskEncryption,
    antimalwarePolicy,
    defenderProtectionState,
    defenderTamperProtection = { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: null },
  } = parameters;

  const parameterRows = [
    {
      ruleId: DISK_ENCRYPTION_RULE_ID,
      label: t("providers.common.diskEncryption"),
      facts: [
        t("providers.intune.platforms", { v0: formatPlatforms(diskEncryption.includedPlatforms) }),
        t("providers.intune.owners", { v0: formatOwnerTypes(diskEncryption.includedOwnerTypes) }),
        t("providers.intune.lastSyncWindow2", { v0: formatSyncWindow(diskEncryption.maxDaysSinceLastSync) }),
        formatExcludedDevices(diskEncryption.excludedDeviceIds),
      ],
    },
    {
      ruleId: ANTIMALWARE_POLICY_RULE_ID,
      label: t("providers.intune.antiMalwarePolicy"),
      facts: [
        <>{t("providers.intune.policies")} <BreakAtSeparators value={formatPolicyIds(antimalwarePolicy.selectedCompliancePolicyIds)} /></>,
        t("providers.intune.owners", { v0: formatOwnerTypes(antimalwarePolicy.includedOwnerTypes) }),
        t("providers.intune.lastSyncWindow2", { v0: formatSyncWindow(antimalwarePolicy.maxDaysSinceLastSync) }),
        formatExcludedDevices(antimalwarePolicy.excludedDeviceIds),
      ],
    },
    {
      ruleId: DEFENDER_PROTECTION_RULE_ID,
      label: t("providers.intune.defenderProtectionState"),
      facts: [
        t("providers.intune.owners", { v0: formatOwnerTypes(defenderProtectionState.includedOwnerTypes) }),
        t("providers.intune.lastSyncWindow2", { v0: formatSyncWindow(defenderProtectionState.maxDaysSinceLastSync) }),
        formatExcludedDevices(defenderProtectionState.excludedDeviceIds),
      ],
    },
    {
      ruleId: DEFENDER_TAMPER_RULE_ID,
      label: t("providers.intune.defenderTamperProtection"),
      facts: [
        t("providers.intune.owners", { v0: formatOwnerTypes(defenderTamperProtection.includedOwnerTypes) }),
        t("providers.intune.lastSyncWindow2", { v0: formatSyncWindow(defenderTamperProtection.maxDaysSinceLastSync) }),
        formatExcludedDevices(defenderTamperProtection.excludedDeviceIds),
      ],
    },
  ];

  const diskDevices = run && !run.failure
    ? run.diskEncryption.devices.filter((device) => device.standing !== "out_of_scope")
    : [];
  const antimalwareDevices = run && !run.failure
    ? run.antimalwarePolicy.devices.filter((device) => device.standing !== "out_of_scope")
    : [];
  const defenderDevices = run && !run.failure
    ? run.defenderProtectionState.devices.filter((device) => device.standing !== "out_of_scope")
    : [];
  const tamperDevices = run && !run.failure && run.defenderTamperProtection
    ? run.defenderTamperProtection.devices.filter((device) => device.standing !== "out_of_scope")
    : [];
  const hasAnyDevices = diskDevices.length > 0
    || antimalwareDevices.length > 0
    || defenderDevices.length > 0
    || tamperDevices.length > 0;

  return (
    <Region title={t("providers.common.devices")}>
      <Rows aria-label={t("providers.intune.microsoftIntuneParametersByCheck")}>
        {parameterRows.map((row) => {
          const settingsLink = <ActionLink isFlush href={testRecordHref(row.ruleId, "settings")} label={t("providers.intune.settings")} />;
          return (
            <ListItem
              key={row.ruleId}
              label={row.label}
              description={(
                <TightStack>
                  <InlineFacts items={row.facts} />
                  {narrow && settingsLink}
                </TightStack>
              )}
              endContent={narrow ? undefined : settingsLink}
            />
          );
        })}
      </Rows>

      {!run ? (
        <Text color="secondary">
          {disconnected
            ? t("providers.intune.noRunYetReconnectMicrosoftIntuneToRead")
            : t("providers.intune.noRunYetChooseToReadManagedDevices", { v0: runLabel })}
        </Text>
      ) : run.failure ? (
        <Text color="secondary">{t("providers.intune.theLatestRunCouldNotReadManagedDevices")}</Text>
      ) : !hasAnyDevices ? (
        <Text color="secondary">{t("providers.intune.noManagedDevicesWereInScopeInThe")}</Text>
      ) : (
        <>
          {diskDevices.length > 0 && (
            <Region level={3} title={t("providers.intune.diskEncryptionDevices")}>
              <DiskEncryptionDevicesTable devices={diskDevices} />
            </Region>
          )}
          {antimalwareDevices.length > 0 && (
            <Region level={3} title={t("providers.intune.antiMalwarePolicyDevices")}>
              <AntimalwareDevicesTable devices={antimalwareDevices} />
            </Region>
          )}
          {defenderDevices.length > 0 && (
            <Region level={3} title={t("providers.intune.defenderProtectionDevices")}>
              <DefenderDevicesTable devices={defenderDevices} />
            </Region>
          )}
          {tamperDevices.length > 0 && (
            <Region level={3} title={t("providers.intune.defenderTamperProtectionDevices")}>
              <DefenderTamperDevicesTable devices={tamperDevices} />
            </Region>
          )}
        </>
      )}
    </Region>
  );
}
