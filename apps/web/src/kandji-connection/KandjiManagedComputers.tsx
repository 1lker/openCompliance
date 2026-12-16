import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  FILEVAULT_RULE_ID,
  type KandjiFileVaultAssessment,
  type KandjiFileVaultComputer,
  type KandjiFileVaultParameters,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

function daysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2", { count: days, amount: formatCount(days) });
}

function blueprintIdsText(blueprintIds: readonly string[]): string {
  return blueprintIds.length === 0 ? connectorText("providers.common.none") : blueprintIds.join(", ");
}

function computerTitle(computer: KandjiFileVaultComputer): string {
  return computer.name?.trim() || computer.serialNumber?.trim() || computer.deviceId.trim() || computer.deviceId;
}

type ComputerSubtitle = { kind: "machine"; value: string } | { kind: "missing_serial" } | null;

function computerSubtitle(computer: KandjiFileVaultComputer): ComputerSubtitle {
  const name = computer.name?.trim() || null;
  const serial = computer.serialNumber?.trim() || null;
  const id = computer.deviceId.trim() || null;
  if (!serial) return { kind: "missing_serial" };
  if (name) return { kind: "machine", value: serial };
  return id && id !== serial ? { kind: "machine", value: id } : null;
}

function userEmailText(email: string | null): string | null {
  return email?.trim() || null;
}

function keyEscrowText(computer: KandjiFileVaultComputer): string {
  if (computer.keyEscrowed === true) return computer.keyType ? connectorText("providers.kandji.escrowed2", { v0: computer.keyType }) : connectorText("providers.common.escrowed");
  if (computer.keyEscrowed === false) return connectorText("providers.common.notEscrowed");
  return connectorText("providers.common.notReported");
}

function ComputerCell({ computer }: { computer: KandjiFileVaultComputer }) {
  const { t } = useTranslation("evidence-connectors");
  const subtitle = computerSubtitle(computer);
  return (
    <TightStack>
      <Text weight="semibold">{computerTitle(computer)}</Text>
      {subtitle?.kind === "machine" && (
        <MachineText type="supporting" color="secondary">{subtitle.value}</MachineText>
      )}
      {subtitle?.kind === "missing_serial" && (
        <Text type="supporting" color="secondary">{t("providers.common.missingSerial")}</Text>
      )}
    </TightStack>
  );
}

function UserCell({ email }: { email: string | null }) {
  const { t } = useTranslation("evidence-connectors");
  const value = userEmailText(email);
  return value ? <BreakAtSeparators value={value} /> : <Text color="secondary">{t("providers.common.notAssigned")}</Text>;
}

function OsCell({ computer }: { computer: KandjiFileVaultComputer }) {
  const { t } = useTranslation("evidence-connectors");
  const version = computer.osVersion?.trim() || null;
  if (!version) return <Text color="secondary">{t("providers.common.notReported")}</Text>;
  return <Text>{version}</Text>;
}

function EscrowCell({ computer }: { computer: KandjiFileVaultComputer }) {
  const { t } = useTranslation("evidence-connectors");
  if (computer.keyEscrowed === null) return <Text color="secondary">{t("providers.common.notReported")}</Text>;
  return <Text>{keyEscrowText(computer)}</Text>;
}

function FileVaultComputersTable({ computers }: { computers: readonly KandjiFileVaultComputer[] }) {
  const { t } = useTranslation("evidence-connectors");
  const userCell = (item: KandjiFileVaultComputer) => <UserCell email={item.userEmail} />;
  const osCell = (item: KandjiFileVaultComputer) => <OsCell computer={item} />;
  const escrowCell = (item: KandjiFileVaultComputer) => <EscrowCell computer={item} />;
  const checkinCell = (item: KandjiFileVaultComputer) => (
    item.lastCheckin ? <DateText value={item.lastCheckin} withTime /> : <Text color="secondary">{t("providers.common.never")}</Text>
  );
  const standingCell = (item: KandjiFileVaultComputer) => (
    <LifecycleText kind="kandji_filevault" state={item.standing} />
  );

  const narrowColumns: TableColumn<KandjiFileVaultComputer>[] = [{
    key: "deviceId",
    header: t("providers.common.computer"),
    width: proportional(1),
    renderCell: (item) => {
      const subtitle = computerSubtitle(item);
      const email = userEmailText(item.userEmail);
      const os = item.osVersion?.trim() || null;
      return (
        <TightStack>
          <Text weight="semibold">{computerTitle(item)}</Text>
          <InlineFacts
            items={[
              subtitle?.kind === "machine"
                ? <MachineText type="supporting" color="secondary">{subtitle.value}</MachineText>
                : subtitle?.kind === "missing_serial"
                  ? t("providers.common.missingSerial")
                  : null,
              email ? <BreakAtSeparators value={email} /> : t("providers.common.notAssigned"),
              os,
              item.keyEscrowed !== null ? keyEscrowText(item) : null,
              item.lastCheckin ? <>{t("providers.kandji.checkedIn")} <DateText value={item.lastCheckin} withTime /></> : t("providers.kandji.neverCheckedIn"),
            ]}
          />
          {standingCell(item)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<KandjiFileVaultComputer>[] = [
    { key: "deviceId", header: t("providers.common.computer"), width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => <ComputerCell computer={item} /> },
    { key: "userEmail", header: t("providers.common.user"), width: proportional(1.3, { minWidth: 0 }), renderCell: userCell },
    { key: "osVersion", header: t("providers.kandji.os"), width: proportional(0.8, { minWidth: 0 }), renderCell: osCell },
    { key: "keyEscrowed", header: t("providers.common.recoveryKey"), width: proportional(0.9, { minWidth: 0 }), renderCell: escrowCell },
    { key: "lastCheckin", header: t("providers.kandji.lastCheckIn"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkinCell },
    { key: "standing", header: t("providers.common.filevault"), width: proportional(1.2, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.kandji.kandjiIruFileVaultComputers")}
      data={computers}
      idKey="deviceId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Whether FileVault collection completed for every managed Mac (a run whose only partial reason
 * is an unset operator setting still read the full fleet, whereas an empty `coverageReasons` list
 * or any operational/permission gap did not).
 */
export function hasCompleteCollection(filevault: KandjiFileVaultAssessment): boolean {
  if (filevault.coverage === "complete") return true;
  return filevault.coverage === "partial"
    && filevault.coverageReasons.length > 0
    && filevault.coverageReasons.every((reason) => reason === "setting_not_set");
}

/**
 * Operator settings and per-computer FileVault results from the latest Kandji (Iru) run.
 * Managed non-Mac computers are recorded to the shared device roster while FileVault scopes to managed Macs.
 */
export default function KandjiManagedComputers({
  parameters,
  filevault,
  hasRun,
  disconnected,
}: {
  parameters: KandjiFileVaultParameters;
  filevault: KandjiFileVaultAssessment | null;
  hasRun: boolean;
  disconnected: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const inScope = filevault?.computers.filter((computer) => computer.standing !== "out_of_scope") ?? [];
  const unreadable = filevault !== null
    && (filevault.coverage === "unknown" || (!hasCompleteCollection(filevault) && filevault.inScope === 0));

  return (
    <Region
      title={t("providers.common.managedMacs")}
      description={t("providers.kandji.managedMacsOutsideExcludedBlueprintsEvaluatedForFileVault")}
      actions={<ActionLink href={testRecordHref(FILEVAULT_RULE_ID, "settings")} label={t("providers.common.filevaultSettings")} />}
    >
      {!hasRun && (
        <Text as="p" color="secondary">
          {disconnected
            ? t("providers.kandji.noRunYetReconnectKandjiIruToRead")
            : t("providers.kandji.noRunYetChooseRunNowToRead2")}
        </Text>
      )}

      <Facts placement="page" aria-label={t("providers.common.filevaultParameters")}>
        <MetadataListItem label={t("providers.common.checkInAgeWindow")}>
          {daysText(parameters.maxDaysSinceLastCheckin)}
        </MetadataListItem>
        <MetadataListItem label={t("providers.kandji.excludedBlueprints")}>
          {blueprintIdsText(parameters.excludedBlueprintIds)}
        </MetadataListItem>
        {filevault && !unreadable && (
          <MetadataListItem label={t("providers.common.encrypted")}>
            {t("providers.common.of2", { v0: formatCount(filevault.encrypted), v1: formatCount(filevault.inScope) })}
          </MetadataListItem>
        )}
      </Facts>

      {filevault && (
        unreadable ? (
          <Text as="p" color="secondary">
            {filevault.reason.trim() || t("providers.kandji.managedMacsCouldNotBeReadInThe")}
          </Text>
        ) : inScope.length > 0 ? (
          <FileVaultComputersTable computers={inScope} />
        ) : (
          <Text as="p" color="secondary">{t("providers.common.noManagedMacsInScopeInTheLatest")}</Text>
        )
      )}
    </Region>
  );
}
