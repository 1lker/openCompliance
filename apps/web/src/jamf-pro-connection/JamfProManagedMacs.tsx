import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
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
import { ActionLink } from "../ui/layout/ActionLink";

type ComputerIdentity = {
  computerId: string;
  name: string | null;
  serialNumber: string | null;
};

function daysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2", { count: days, amount: formatCount(days) });
}

function groupIdsText(groupIds: readonly string[]): string {
  return groupIds.length === 0 ? connectorText("providers.common.none") : groupIds.join(", ");
}

function approvedAppsText(apps: readonly string[] | null): string {
  if (apps === null) return connectorText("providers.common.notSet");
  return apps.length === 0 ? connectorText("providers.common.none") : apps.join(", ");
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
  const { t } = useTranslation("evidence-connectors");
  const value = userEmailText(email);
  return value ? <BreakAtSeparators value={value} /> : <Text color="secondary">{t("providers.common.notAssigned")}</Text>;
}

function FileVaultComputersTable({ computers }: { computers: readonly JamfProFileVaultComputer[] }) {
  const { t } = useTranslation("evidence-connectors");
  const userCell = (item: JamfProFileVaultComputer) => <UserCell email={item.userEmail} />;
  const reportedCell = (item: JamfProFileVaultComputer) => (
    item.reportDate ? <DateText value={item.reportDate} withTime /> : <Text color="secondary">{t("providers.common.never")}</Text>
  );
  const standingCell = (item: JamfProFileVaultComputer) => (
    <LifecycleText kind="jamf_pro_filevault" state={item.standing} detail={filevaultDetail(item)} />
  );
  const narrowColumns: TableColumn<JamfProFileVaultComputer>[] = [{
    key: "computerId",
    header: t("providers.common.computer"),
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
              email ? <BreakAtSeparators value={email} /> : t("providers.common.notAssigned"),
              item.reportDate ? <>{t("providers.common.reported")} <DateText value={item.reportDate} withTime /></> : t("providers.common.neverReported"),
            ]}
          />
          {standingCell(item)}
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<JamfProFileVaultComputer>[] = [
    { key: "computerId", header: t("providers.common.computer"), width: proportional(1.3, { minWidth: 0 }), renderCell: (item) => <ComputerCell computer={item} /> },
    { key: "userEmail", header: t("providers.common.user"), width: proportional(1.4, { minWidth: 0 }), renderCell: userCell },
    { key: "reportDate", header: t("providers.jamfPro.lastReport"), width: proportional(1.1, { minWidth: 0 }), renderCell: reportedCell },
    { key: "standing", header: t("providers.common.filevault"), width: proportional(1.2, { minWidth: 0 }), renderCell: standingCell },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.jamfPro.jamfProFileVaultComputers")}
      data={computers}
      idKey="computerId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AntimalwareComputersTable({ computers }: { computers: readonly JamfProAntimalwareComputer[] }) {
  const { t } = useTranslation("evidence-connectors");
  const userCell = (item: JamfProAntimalwareComputer) => <UserCell email={item.userEmail} />;
  const reportedCell = (item: JamfProAntimalwareComputer) => (
    item.reportDate ? <DateText value={item.reportDate} withTime /> : <Text color="secondary">{t("providers.common.never")}</Text>
  );
  const standingCell = (item: JamfProAntimalwareComputer) => (
    <LifecycleText kind="jamf_pro_antimalware" state={item.standing} detail={matchedApplicationText(item.matchedApplication)} />
  );
  const narrowColumns: TableColumn<JamfProAntimalwareComputer>[] = [{
    key: "computerId",
    header: t("providers.common.computer"),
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
              email ? <BreakAtSeparators value={email} /> : t("providers.common.notAssigned"),
              item.reportDate ? <>{t("providers.common.reported")} <DateText value={item.reportDate} withTime /></> : t("providers.common.neverReported"),
            ]}
          />
          {standingCell(item)}
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<JamfProAntimalwareComputer>[] = [
    { key: "computerId", header: t("providers.common.computer"), width: proportional(1.3, { minWidth: 0 }), renderCell: (item) => <ComputerCell computer={item} /> },
    { key: "userEmail", header: t("providers.common.user"), width: proportional(1.4, { minWidth: 0 }), renderCell: userCell },
    { key: "reportDate", header: t("providers.jamfPro.lastReport"), width: proportional(1.1, { minWidth: 0 }), renderCell: reportedCell },
    { key: "standing", header: t("providers.jamfPro.antiMalware"), width: proportional(1.2, { minWidth: 0 }), renderCell: standingCell },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.jamfPro.jamfProAntiMalwareComputers")}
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
  const { t } = useTranslation("evidence-connectors");
  const filevaultInScope = filevault?.computers.filter((computer) => computer.standing !== "out_of_scope") ?? [];
  const antimalwareInScope = antimalware?.computers.filter((computer) => computer.standing !== "out_of_scope") ?? [];

  return (
    <Region
      title={t("providers.common.managedMacs")}
      description={t("providers.jamfPro.managedMacsOutsideExcludedComputerGroupsFileVaultAnd")}
    >
      {!hasRun && (
        <Text as="p" color="secondary">
          {disconnected
            ? t("providers.jamfPro.noRunYetReconnectJamfProToRead")
            : t("providers.jamfPro.noRunYetChooseRunNowToRead")}
        </Text>
      )}

      <Region
        level={3}
        title={t("providers.common.filevault")}
        description={t("providers.jamfPro.bootVolumeFileVaultStateOnManagedMacsReport")}
        actions={<ActionLink href={testHref(FILEVAULT_RULE_ID)} label={t("providers.common.filevaultSettings")} />}
      >
        <Facts placement="page" aria-label={t("providers.common.filevaultParameters")}>
          <MetadataListItem label={t("providers.jamfPro.inventoryReportAgeWindow")}>
            {daysText(filevaultParameters.maxDaysSinceInventoryReport)}
          </MetadataListItem>
          <MetadataListItem label={t("providers.jamfPro.excludedComputerGroups")}>
            {groupIdsText(filevaultParameters.excludedComputerGroupIds)}
          </MetadataListItem>
          {filevault && (
            <MetadataListItem label={t("providers.common.encrypted")}>
              {t("providers.common.of2", { v0: formatCount(filevault.encrypted), v1: formatCount(filevault.inScope) })}
            </MetadataListItem>
          )}
        </Facts>
        {filevault && (
          filevaultInScope.length > 0 ? (
            <FileVaultComputersTable computers={filevaultInScope} />
          ) : (
            <Text as="p" color="secondary">{t("providers.common.noManagedMacsInScopeInTheLatest")}</Text>
          )
        )}
      </Region>

      <Region
        level={3}
        title={t("providers.jamfPro.antiMalware")}
        description={t("providers.jamfPro.installedApprovedAntiMalwareOrEDRApplicationsOn")}
        actions={<ActionLink href={testHref(ANTIMALWARE_RULE_ID)} label={t("providers.jamfPro.antiMalwareSettings")} />}
      >
        <Facts placement="page" aria-label={t("providers.jamfPro.antiMalwareParameters")}>
          <MetadataListItem label={t("providers.jamfPro.inventoryReportAgeWindow")}>
            {daysText(antimalwareParameters.maxDaysSinceInventoryReport)}
          </MetadataListItem>
          <MetadataListItem label={t("providers.jamfPro.approvedAntiMalwareApplications")}>
            {approvedAppsText(antimalwareParameters.approvedApplications)}
          </MetadataListItem>
          <MetadataListItem label={t("providers.jamfPro.excludedComputerGroups")}>
            {groupIdsText(antimalwareParameters.excludedComputerGroupIds)}
          </MetadataListItem>
          {antimalware && (
            <MetadataListItem label={t("providers.jamfPro.installed")}>
              {t("providers.common.of2", { v0: formatCount(antimalware.installed), v1: formatCount(antimalware.inScope) })}
            </MetadataListItem>
          )}
        </Facts>
        {antimalware && (
          antimalwareInScope.length > 0 ? (
            <AntimalwareComputersTable computers={antimalwareInScope} />
          ) : (
            <Text as="p" color="secondary">{t("providers.common.noManagedMacsInScopeInTheLatest")}</Text>
          )
        )}
      </Region>
    </Region>
  );
}
