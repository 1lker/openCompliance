import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { testHref } from "../test-catalog/display";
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
    : <Text color="secondary">Not assigned</Text>;
}

function DiskEncryptionDevicesTable({ devices }: { devices: readonly IntuneDiskEncryptionDeviceResult[] }) {
  const synced = (item: IntuneDiskEncryptionDeviceResult) => (
    item.lastSyncDateTime ? <DateText value={item.lastSyncDateTime} withTime /> : <Text color="secondary">Never</Text>
  );
  const standing = (item: IntuneDiskEncryptionDeviceResult) => (
    <LifecycleText kind="intune_disk_encryption" state={item.standing} />
  );
  const narrowColumns: TableColumn<IntuneDiskEncryptionDeviceResult>[] = [{
    key: "device",
    header: "Device",
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold">{deviceDisplayName(item)}</Text>
        <InlineFacts
          items={[
            deviceOsLabel(item),
            item.userPrincipalName ? <BreakAtSeparators value={item.userPrincipalName} /> : "Not assigned",
            item.lastSyncDateTime ? <>Last sync <DateText value={item.lastSyncDateTime} withTime /></> : "Never synced",
          ]}
        />
        {standing(item)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<IntuneDiskEncryptionDeviceResult>[] = [
    { key: "device", header: "Device", width: proportional(1.3, { minWidth: 0 }), renderCell: deviceCell },
    { key: "user", header: "User", width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => userCell(item.userPrincipalName) },
    { key: "time", header: "Last sync", width: proportional(1.1, { minWidth: 0 }), renderCell: synced },
    { key: "standing", header: "Encryption", width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Disk encryption devices"
      data={devices}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AntimalwareDevicesTable({ devices }: { devices: readonly IntuneAntimalwareDeviceResult[] }) {
  const reportedAt = (item: IntuneAntimalwareDeviceResult) => item.lastReportedDateTime ?? item.lastSyncDateTime;
  const reported = (item: IntuneAntimalwareDeviceResult) => {
    const time = reportedAt(item);
    return time ? <DateText value={time} withTime /> : <Text color="secondary">Never</Text>;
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
    header: "Device",
    width: proportional(1),
    renderCell: (item) => {
      const time = reportedAt(item);
      return (
        <TightStack>
          <Text weight="semibold">{deviceDisplayName(item)}</Text>
          <InlineFacts
            items={[
              deviceOsLabel(item),
              item.userPrincipalName ? <BreakAtSeparators value={item.userPrincipalName} /> : "Not assigned",
              time ? <>Reported <DateText value={time} withTime /></> : "Never reported",
            ]}
          />
          {standing(item)}
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<IntuneAntimalwareDeviceResult>[] = [
    { key: "device", header: "Device", width: proportional(1.3, { minWidth: 0 }), renderCell: deviceCell },
    { key: "user", header: "User", width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => userCell(item.userPrincipalName) },
    { key: "time", header: "Last reported", width: proportional(1.1, { minWidth: 0 }), renderCell: reported },
    { key: "standing", header: "Policy status", width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Anti-malware policy devices"
      data={devices}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function DefenderDevicesTable({ devices }: { devices: readonly IntuneDefenderDeviceResult[] }) {
  const reported = (item: IntuneDefenderDeviceResult) => (
    item.lastReportedDateTime ? <DateText value={item.lastReportedDateTime} withTime /> : <Text color="secondary">Never</Text>
  );
  const standing = (item: IntuneDefenderDeviceResult) => (
    <LifecycleText kind="intune_defender" state={item.standing} />
  );
  const narrowColumns: TableColumn<IntuneDefenderDeviceResult>[] = [{
    key: "device",
    header: "Device",
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold">{deviceDisplayName(item)}</Text>
        <InlineFacts
          items={[
            deviceOsLabel(item),
            item.userPrincipalName ? <BreakAtSeparators value={item.userPrincipalName} /> : "Not assigned",
            item.lastReportedDateTime ? <>Reported <DateText value={item.lastReportedDateTime} withTime /></> : "Never reported",
          ]}
        />
        {standing(item)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<IntuneDefenderDeviceResult>[] = [
    { key: "device", header: "Device", width: proportional(1.3, { minWidth: 0 }), renderCell: deviceCell },
    { key: "user", header: "User", width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => userCell(item.userPrincipalName) },
    { key: "time", header: "Last reported", width: proportional(1.1, { minWidth: 0 }), renderCell: reported },
    { key: "standing", header: "Protection", width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Defender protection devices"
      data={devices}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function DefenderTamperDevicesTable({ devices }: { devices: readonly IntuneDefenderTamperDeviceResult[] }) {
  const reportedAt = (item: IntuneDefenderTamperDeviceResult) => item.lastReportedDateTime ?? item.lastSyncDateTime;
  const reported = (item: IntuneDefenderTamperDeviceResult) => {
    const time = reportedAt(item);
    return time ? <DateText value={time} withTime /> : <Text color="secondary">Never</Text>;
  };
  const standing = (item: IntuneDefenderTamperDeviceResult) => (
    <LifecycleText kind="intune_defender" state={item.standing} />
  );
  const narrowColumns: TableColumn<IntuneDefenderTamperDeviceResult>[] = [{
    key: "device",
    header: "Device",
    width: proportional(1),
    renderCell: (item) => {
      const time = reportedAt(item);
      return (
        <TightStack>
          <Text weight="semibold">{deviceDisplayName(item)}</Text>
          <InlineFacts
            items={[
              deviceOsLabel(item),
              item.userPrincipalName ? <BreakAtSeparators value={item.userPrincipalName} /> : "Not assigned",
              time ? <>Reported <DateText value={time} withTime /></> : "Never reported",
            ]}
          />
          {standing(item)}
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<IntuneDefenderTamperDeviceResult>[] = [
    { key: "device", header: "Device", width: proportional(1.3, { minWidth: 0 }), renderCell: deviceCell },
    { key: "user", header: "User", width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => userCell(item.userPrincipalName) },
    { key: "time", header: "Last reported", width: proportional(1.1, { minWidth: 0 }), renderCell: reported },
    { key: "standing", header: "Tamper Protection", width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Defender Tamper Protection devices"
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
      label: "Disk encryption",
      facts: [
        `Platforms: ${formatPlatforms(diskEncryption.includedPlatforms)}`,
        `Owners: ${formatOwnerTypes(diskEncryption.includedOwnerTypes)}`,
        `Last-sync window: ${formatSyncWindow(diskEncryption.maxDaysSinceLastSync)}`,
        formatExcludedDevices(diskEncryption.excludedDeviceIds),
      ],
    },
    {
      ruleId: ANTIMALWARE_POLICY_RULE_ID,
      label: "Anti-malware policy",
      facts: [
        <>Policies: <BreakAtSeparators value={formatPolicyIds(antimalwarePolicy.selectedCompliancePolicyIds)} /></>,
        `Owners: ${formatOwnerTypes(antimalwarePolicy.includedOwnerTypes)}`,
        `Last-sync window: ${formatSyncWindow(antimalwarePolicy.maxDaysSinceLastSync)}`,
        formatExcludedDevices(antimalwarePolicy.excludedDeviceIds),
      ],
    },
    {
      ruleId: DEFENDER_PROTECTION_RULE_ID,
      label: "Defender protection state",
      facts: [
        `Owners: ${formatOwnerTypes(defenderProtectionState.includedOwnerTypes)}`,
        `Last-sync window: ${formatSyncWindow(defenderProtectionState.maxDaysSinceLastSync)}`,
        formatExcludedDevices(defenderProtectionState.excludedDeviceIds),
      ],
    },
    {
      ruleId: DEFENDER_TAMPER_RULE_ID,
      label: "Defender Tamper Protection",
      facts: [
        `Owners: ${formatOwnerTypes(defenderTamperProtection.includedOwnerTypes)}`,
        `Last-sync window: ${formatSyncWindow(defenderTamperProtection.maxDaysSinceLastSync)}`,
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
    <Region
      title="Devices"
      description="Resolved parameters per check and managed devices evaluated in the latest run. Each check uses the parameters saved on its own Settings page."
    >
      <Rows aria-label="Microsoft Intune parameters by check">
        {parameterRows.map((row) => {
          const settingsLink = <Link href={testHref(row.ruleId)} hasUnderline>Settings</Link>;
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
            ? "No run yet. Reconnect Microsoft Intune to read managed devices."
            : `No run yet. Choose ${runLabel} to read managed devices from Microsoft Intune.`}
        </Text>
      ) : run.failure ? (
        <Text color="secondary">The latest run could not read managed devices from Microsoft Graph.</Text>
      ) : !hasAnyDevices ? (
        <Text color="secondary">No managed devices were in scope in the latest run.</Text>
      ) : (
        <>
          {diskDevices.length > 0 && (
            <Region
              level={3}
              title="Disk encryption devices"
              meta={`${run.diskEncryption.encrypted} of ${run.diskEncryption.inScope} encrypted`}
            >
              <DiskEncryptionDevicesTable devices={diskDevices} />
            </Region>
          )}
          {antimalwareDevices.length > 0 && (
            <Region
              level={3}
              title="Anti-malware policy devices"
              meta={`${run.antimalwarePolicy.compliant} of ${run.antimalwarePolicy.inScope} compliant`}
            >
              <AntimalwareDevicesTable devices={antimalwareDevices} />
            </Region>
          )}
          {defenderDevices.length > 0 && (
            <Region
              level={3}
              title="Defender protection devices"
              meta={`${run.defenderProtectionState.protected} of ${run.defenderProtectionState.inScope} protected`}
            >
              <DefenderDevicesTable devices={defenderDevices} />
            </Region>
          )}
          {tamperDevices.length > 0 && run.defenderTamperProtection && (
            <Region
              level={3}
              title="Defender Tamper Protection devices"
              meta={`${run.defenderTamperProtection.protected} of ${run.defenderTamperProtection.inScope} protected`}
            >
              <DefenderTamperDevicesTable devices={tamperDevices} />
            </Region>
          )}
        </>
      )}
    </Region>
  );
}
