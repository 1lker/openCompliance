import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  ANTIMALWARE_RULE_ID,
  FILEVAULT_RULE_ID,
  type JamfProAntimalwareAssessment,
  type JamfProAntimalwareComputer,
  type JamfProAntimalwareParameters,
  type JamfProApplication,
  type JamfProFileVaultAssessment,
  type JamfProFileVaultComputer,
  type JamfProFileVaultParameters,
} from "./transport";

type ComputerIdentity = {
  computerId: string;
  name: string | null;
  serialNumber: string | null;
};

function daysText(days: number | null): string {
  if (days === null) return "Not set";
  return days === 1 ? "1 day" : `${days} days`;
}

function groupIdsText(groupIds: readonly string[]): string {
  return groupIds.length === 0 ? "None" : groupIds.join(", ");
}

function approvedAppsText(apps: readonly string[] | null): string {
  if (apps === null) return "Not set";
  return apps.length === 0 ? "None" : apps.join(", ");
}

function computerTitle(computer: ComputerIdentity): string {
  return computer.name?.trim() || computer.serialNumber?.trim() || computer.computerId.trim() || computer.computerId;
}

function computerSubtitle(computer: ComputerIdentity): string | null {
  const name = computer.name?.trim() || null;
  const serial = computer.serialNumber?.trim() || null;
  const id = computer.computerId.trim() || null;
  if (name && serial) return serial;
  if (name || serial) return id;
  return null;
}

function userEmailText(email: string | null): string | null {
  return email?.trim() || null;
}

function filevaultDetail(computer: JamfProFileVaultComputer): string | undefined {
  if (computer.standing === "undecided_state" && computer.filevaultState) {
    return computer.filevaultPercent !== null
      ? `${computer.filevaultState} (${computer.filevaultPercent}%)`
      : computer.filevaultState;
  }
  if (computer.standing === "not_encrypted" && computer.filevaultState && computer.filevaultState !== "UNENCRYPTED") {
    return computer.filevaultState;
  }
  return undefined;
}

function matchedApplicationText(app: JamfProApplication | null): string | undefined {
  if (!app) return undefined;
  const label = app.name ?? app.bundleId;
  if (!label) return undefined;
  return app.version ? `${label} (${app.version})` : label;
}

function ComputerCell({ computer }: { computer: ComputerIdentity }) {
  const subtitle = computerSubtitle(computer);
  return (
    <TightStack>
      <Text weight="semibold">{computerTitle(computer)}</Text>
      {subtitle && <MachineText type="supporting" color="secondary">{subtitle}</MachineText>}
    </TightStack>
  );
}

function UserCell({ email }: { email: string | null }) {
  const value = userEmailText(email);
  return value ? <BreakAtSeparators value={value} /> : <Text color="secondary">Not assigned</Text>;
}

function FileVaultComputersTable({ computers }: { computers: readonly JamfProFileVaultComputer[] }) {
  const userCell = (item: JamfProFileVaultComputer) => <UserCell email={item.userEmail} />;
  const reportedCell = (item: JamfProFileVaultComputer) => (
    item.reportDate ? <DateText value={item.reportDate} withTime /> : <Text color="secondary">Never</Text>
  );
  const standingCell = (item: JamfProFileVaultComputer) => (
    <LifecycleText kind="jamf_pro_filevault" state={item.standing} detail={filevaultDetail(item)} />
  );
  const narrowColumns: TableColumn<JamfProFileVaultComputer>[] = [{
    key: "computerId",
    header: "Computer",
    width: proportional(1),
    renderCell: (item) => {
      const subtitle = computerSubtitle(item);
      const email = userEmailText(item.userEmail);
      return (
        <TightStack>
          <Text weight="semibold">{computerTitle(item)}</Text>
          <InlineFacts
            items={[
              subtitle ? <MachineText type="supporting" color="secondary">{subtitle}</MachineText> : null,
              email ? <BreakAtSeparators value={email} /> : "Not assigned",
              item.reportDate ? <>Reported <DateText value={item.reportDate} withTime /></> : "Never reported",
            ]}
          />
          {standingCell(item)}
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<JamfProFileVaultComputer>[] = [
    { key: "computerId", header: "Computer", width: proportional(1.3, { minWidth: 0 }), renderCell: (item) => <ComputerCell computer={item} /> },
    { key: "userEmail", header: "User", width: proportional(1.4, { minWidth: 0 }), renderCell: userCell },
    { key: "reportDate", header: "Last report", width: proportional(1.1, { minWidth: 0 }), renderCell: reportedCell },
    { key: "standing", header: "FileVault", width: proportional(1.2, { minWidth: 0 }), renderCell: standingCell },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Jamf Pro FileVault computers"
      data={computers}
      idKey="computerId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AntimalwareComputersTable({ computers }: { computers: readonly JamfProAntimalwareComputer[] }) {
  const userCell = (item: JamfProAntimalwareComputer) => <UserCell email={item.userEmail} />;
  const reportedCell = (item: JamfProAntimalwareComputer) => (
    item.reportDate ? <DateText value={item.reportDate} withTime /> : <Text color="secondary">Never</Text>
  );
  const standingCell = (item: JamfProAntimalwareComputer) => (
    <LifecycleText kind="jamf_pro_antimalware" state={item.standing} detail={matchedApplicationText(item.matchedApplication)} />
  );
  const narrowColumns: TableColumn<JamfProAntimalwareComputer>[] = [{
    key: "computerId",
    header: "Computer",
    width: proportional(1),
    renderCell: (item) => {
      const subtitle = computerSubtitle(item);
      const email = userEmailText(item.userEmail);
      return (
        <TightStack>
          <Text weight="semibold">{computerTitle(item)}</Text>
          <InlineFacts
            items={[
              subtitle ? <MachineText type="supporting" color="secondary">{subtitle}</MachineText> : null,
              email ? <BreakAtSeparators value={email} /> : "Not assigned",
              item.reportDate ? <>Reported <DateText value={item.reportDate} withTime /></> : "Never reported",
            ]}
          />
          {standingCell(item)}
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<JamfProAntimalwareComputer>[] = [
    { key: "computerId", header: "Computer", width: proportional(1.3, { minWidth: 0 }), renderCell: (item) => <ComputerCell computer={item} /> },
    { key: "userEmail", header: "User", width: proportional(1.4, { minWidth: 0 }), renderCell: userCell },
    { key: "reportDate", header: "Last report", width: proportional(1.1, { minWidth: 0 }), renderCell: reportedCell },
    { key: "standing", header: "Anti-malware", width: proportional(1.2, { minWidth: 0 }), renderCell: standingCell },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Jamf Pro anti-malware computers"
      data={computers}
      idKey="computerId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Per-rule parameters and local managed Mac results for FileVault and anti-malware.
 * Each rule resolves its own inventory report age window and excluded groups independently,
 * so the two rules are always shown separately and linked to their own Settings pages.
 */
export default function JamfProManagedMacs({
  filevaultParameters,
  antimalwareParameters,
  filevault,
  antimalware,
  hasRun,
  disconnected,
}: {
  filevaultParameters: JamfProFileVaultParameters;
  antimalwareParameters: JamfProAntimalwareParameters;
  filevault: JamfProFileVaultAssessment | null;
  antimalware: JamfProAntimalwareAssessment | null;
  hasRun: boolean;
  disconnected: boolean;
}) {
  const filevaultInScope = filevault?.computers.filter((computer) => computer.standing !== "out_of_scope") ?? [];
  const antimalwareInScope = antimalware?.computers.filter((computer) => computer.standing !== "out_of_scope") ?? [];

  return (
    <Region
      title="Managed Macs"
      description="Managed Macs outside excluded computer groups. FileVault and anti-malware settings are configured independently on each test's Settings page."
    >
      {!hasRun && (
        <Text as="p" color="secondary">
          {disconnected
            ? "No run yet. Reconnect Jamf Pro to read managed Macs."
            : "No run yet. Choose Run now to read managed Macs from Jamf Pro."}
        </Text>
      )}

      <Region
        level={3}
        title="FileVault"
        description="Boot volume FileVault state on managed Macs. Report window and excluded groups come from FileVault Settings."
        actions={<Link href={testHref(FILEVAULT_RULE_ID)} hasUnderline>FileVault Settings</Link>}
      >
        <Facts placement="page" aria-label="FileVault parameters">
          <MetadataListItem label="Inventory report age window">
            {daysText(filevaultParameters.maxDaysSinceInventoryReport)}
          </MetadataListItem>
          <MetadataListItem label="Excluded computer groups">
            {groupIdsText(filevaultParameters.excludedComputerGroupIds)}
          </MetadataListItem>
          {filevault && (
            <MetadataListItem label="Encrypted">
              {`${filevault.encrypted} of ${filevault.inScope}`}
            </MetadataListItem>
          )}
        </Facts>
        {filevault && (
          filevaultInScope.length > 0 ? (
            <FileVaultComputersTable computers={filevaultInScope} />
          ) : (
            <Text as="p" color="secondary">No managed Macs in scope in the latest run.</Text>
          )
        )}
      </Region>

      <Region
        level={3}
        title="Anti-malware"
        description="Installed approved anti-malware or EDR applications on managed Macs. Report window, approved applications and excluded groups come from Anti-malware Settings."
        actions={<Link href={testHref(ANTIMALWARE_RULE_ID)} hasUnderline>Anti-malware Settings</Link>}
      >
        <Facts placement="page" aria-label="Anti-malware parameters">
          <MetadataListItem label="Inventory report age window">
            {daysText(antimalwareParameters.maxDaysSinceInventoryReport)}
          </MetadataListItem>
          <MetadataListItem label="Approved anti-malware applications">
            {approvedAppsText(antimalwareParameters.approvedApplications)}
          </MetadataListItem>
          <MetadataListItem label="Excluded computer groups">
            {groupIdsText(antimalwareParameters.excludedComputerGroupIds)}
          </MetadataListItem>
          {antimalware && (
            <MetadataListItem label="Installed">
              {`${antimalware.installed} of ${antimalware.inScope}`}
            </MetadataListItem>
          )}
        </Facts>
        {antimalware && (
          antimalwareInScope.length > 0 ? (
            <AntimalwareComputersTable computers={antimalwareInScope} />
          ) : (
            <Text as="p" color="secondary">No managed Macs in scope in the latest run.</Text>
          )
        )}
      </Region>
    </Region>
  );
}
