import { connectorText } from "../connectors/connectorText";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { TestResultCell } from "../ui/status/TestResultCell";
import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineFacts, InlineRow, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import {  type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  DISK_ENCRYPTION_RULE_ID,
  type JumpcloudAdministrator,
  type JumpcloudDiskEncryptionDevice,
  type JumpcloudRuleSummary,
  type JumpcloudRun,
  type JumpcloudTestResult,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

export const DISK_ENCRYPTION_PARAMETER_NAMES: Record<string, string> = {
  get maxDaysSinceLastCheckin() { return connectorText("providers.common.checkInAgeWindow"); },
  get excludedSystemIds() { return connectorText("providers.jumpcloud.excludedSystems"); },
};

const SHIPPED_TESTS = [
  {
    ruleId: "jumpcloud.admin-mfa",
    get title() { return connectorText("providers.common.administratorMultiFactorAuthentication"); },
    summaryOf: (run: JumpcloudRun) => run.receipt.assessment.adminMfa,
  },
  {
    ruleId: "jumpcloud.users-mfa-configured",
    get title() { return connectorText("providers.jumpcloud.activeUsersHaveMFAConfigured"); },
    summaryOf: (run: JumpcloudRun) => run.receipt.assessment.usersMfa,
  },
  {
    ruleId: "jumpcloud.leavers-suspended",
    get title() { return connectorText("providers.jumpcloud.peopleWhoLeftAreSuspendedOrRemoved"); },
    summaryOf: (run: JumpcloudRun) => run.receipt.assessment.leavers,
  },
  {
    ruleId: "jumpcloud.directory-insights-enabled",
    get title() { return connectorText("providers.jumpcloud.directoryInsightsIsEnabled"); },
    summaryOf: (run: JumpcloudRun) => run.receipt.assessment.directoryInsights,
  },
  {
    ruleId: DISK_ENCRYPTION_RULE_ID,
    get title() { return connectorText("providers.jumpcloud.fullDiskEncryptionIsEnabledOnEveryManaged"); },
    summaryOf: (run: JumpcloudRun) => run.receipt.assessment.diskEncryption ?? null,
  },
] as const;

const COVERAGE_KINDS: Record<JumpcloudRuleSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

type JumpcloudTestRow = {
  ruleId: string;
  title: string;
  check: JumpcloudTestResult | null;
  summary: JumpcloudRuleSummary | null;
  unsetSettings?: readonly string[];
  finishedAt: string | null;
};

function buildTestRows(run: JumpcloudRun | null): JumpcloudTestRow[] {
  const checksById = new Map((run?.checks ?? []).map((check) => [check.ruleId, check]));
  const diskEncryptionMissing = (run?.receipt.assessment.diskEncryptionDetail?.missingParameters ?? [])
    .map((name) => DISK_ENCRYPTION_PARAMETER_NAMES[name] ?? name);
  return SHIPPED_TESTS.map((test) => {
    const check = checksById.get(test.ruleId) ?? null;
    const summary = run ? test.summaryOf(run) : null;
    const unsetSettings = test.ruleId === DISK_ENCRYPTION_RULE_ID && diskEncryptionMissing.length > 0
      ? diskEncryptionMissing
      : undefined;
    return {
      ruleId: test.ruleId,
      title: test.title,
      check,
      summary,
      unsetSettings,
      finishedAt: run && (check !== null || summary !== null) ? run.finishedAt : null,
    };
  });
}

export function JumpcloudTestsTable({ run, running }: { run: JumpcloudRun | null; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const rows = buildTestRows(run);

  const resultCell = (row: JumpcloudTestRow) => {
    const outcome = (row.check?.outcome ?? row.summary?.outcome ?? "not_run") as CheckResult;
    if (!row.summary) return <CheckResultBadge result={outcome} />;
    return <TestResultCell result={outcome} coverage={COVERAGE_KINDS[row.summary.coverage]} />;
  };

  // Why the result is short of decided, under the test's title (one chip in the result column).
  const reasonLine = (row: JumpcloudTestRow) => (
    row.summary && row.summary.coverageReasons.length > 0
      ? <Text type="supporting" color="secondary">{reasonText(row.summary.coverageReasons, row.unsetSettings)}</Text>
      : null
  );

  const checkedTime = (row: JumpcloudTestRow) => (
    row.finishedAt
      ? <DateText value={row.finishedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );

  const checkedCell = (row: JumpcloudTestRow) => (
    row.check && row.finishedAt ? (
      <TextLink href={evidenceHref(row.check.checkId)}><DateText value={row.finishedAt} withTime /><VisuallyHidden>{` · ${t("providers.common.openCheck")}`}</VisuallyHidden></TextLink>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
  );

  const narrowColumns: TableColumn<JumpcloudTestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      const description = row.check?.description ?? row.summary?.description;
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {description && <Text type="supporting" color="secondary">{description}</Text>}
          {reasonLine(row)}
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.check && <ActionLink href={evidenceHref(row.check.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<JumpcloudTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => {
        const description = row.check?.description ?? row.summary?.description;
        return (
          <TightStack>
            <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
            {description && <Text type="supporting" color="secondary">{description}</Text>}
            {reasonLine(row)}
          </TightStack>
        );
      },
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.jumpcloud.jumpcloudTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function adminName(admin: JumpcloudAdministrator): string {
  return admin.email ?? admin.id;
}

function AdminMfaCell({ admin }: { admin: JumpcloudAdministrator }) {
  const { t } = useTranslation("evidence-connectors");
  if (admin.suspended) return <Text type="supporting" color="secondary">{t("providers.jumpcloud.notCounted")}</Text>;
  if (admin.enableMultiFactor === true) return <LifecycleText kind="two_step_enrollment" state="enrolled" />;
  if (admin.enableMultiFactor === false) return <LifecycleText kind="two_step_enrollment" state="not_enrolled" />;
  return <Text type="supporting" color="secondary">{t("providers.common.notReported")}</Text>;
}

function AdminStatusCell({ admin }: { admin: JumpcloudAdministrator }) {
  return admin.suspended
    ? <LifecycleText kind="okta_standing" state="suspended" />
    : <LifecycleText kind="member" state="active" />;
}

export function JumpcloudAdministratorsTable({ administrators }: { administrators: readonly JumpcloudAdministrator[] }) {
  const { t } = useTranslation("evidence-connectors");
  const identity = (admin: JumpcloudAdministrator) => (
    <TightStack>
      <Text weight="semibold">{adminName(admin)}</Text>
      {admin.roleName && <Text type="supporting" color="secondary">{admin.roleName}</Text>}
    </TightStack>
  );

  const narrowColumns: TableColumn<JumpcloudAdministrator>[] = [{
    key: "id",
    header: t("providers.common.administrator"),
    width: proportional(1),
    renderCell: (admin) => (
      <TightStack>
        {identity(admin)}
        <InlineRow>
          <AdminStatusCell admin={admin} />
          <AdminMfaCell admin={admin} />
        </InlineRow>
      </TightStack>
    ),
  }];

  const columns: TableColumn<JumpcloudAdministrator>[] = [
    { key: "id", header: t("providers.common.administrator"), width: proportional(1.8, { minWidth: 0 }), renderCell: identity },
    { key: "status", header: t("providers.common.status"), width: proportional(1, { minWidth: 0 }), renderCell: (admin) => <AdminStatusCell admin={admin} /> },
    { key: "mfa", header: t("providers.jumpcloud.mfa"), width: proportional(1.1, { minWidth: 0 }), renderCell: (admin) => <AdminMfaCell admin={admin} /> },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.jumpcloud.jumpcloudAdministrators")}
      data={administrators}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

const PLATFORM_LABELS: Record<JumpcloudDiskEncryptionDevice["platform"], string> = {
  macos: "macOS",
  get windows() { return connectorText("providers.common.windows"); },
  get linux() { return connectorText("providers.common.linux"); },
  ios: "iOS",
  ipados: "iPadOS",
  get android() { return connectorText("providers.common.android"); },
  get chromeos() { return connectorText("providers.common.chromeos"); },
  get other() { return connectorText("providers.common.unknown"); },
};

function deviceTitle(device: JumpcloudDiskEncryptionDevice): string {
  return device.displayName?.trim()
    || device.hostname?.trim()
    || device.serialNumber?.trim()
    || device.systemId;
}

type DeviceSubtitle = { kind: "machine"; value: string } | { kind: "missing_serial" } | null;

function deviceSubtitle(device: JumpcloudDiskEncryptionDevice): DeviceSubtitle {
  const label = device.displayName?.trim() || device.hostname?.trim() || null;
  const serial = device.serialNumber?.trim() || null;
  const id = device.systemId.trim() || null;
  if (!serial) return { kind: "missing_serial" };
  if (label) return { kind: "machine", value: serial };
  return id && id !== serial ? { kind: "machine", value: id } : null;
}

function devicePlatformText(device: JumpcloudDiskEncryptionDevice): string {
  const base = PLATFORM_LABELS[device.platform];
  const version = device.osVersion?.trim();
  if (device.platform === "other" && device.os?.trim()) return device.os.trim();
  return version ? `${base} ${version}` : base;
}

function deviceKeyText(device: JumpcloudDiskEncryptionDevice): string {
  if (device.platform === "linux") return connectorText("providers.jumpcloud.notSupported");
  if (device.keyPresent === true) return connectorText("providers.common.escrowed");
  if (device.keyPresent === false) return connectorText("providers.common.notEscrowed");
  return connectorText("providers.common.notReported");
}

export function JumpcloudDiskEncryptionTable({ devices }: { devices: readonly JumpcloudDiskEncryptionDevice[] }) {
  const { t } = useTranslation("evidence-connectors");
  const computerCell = (device: JumpcloudDiskEncryptionDevice) => {
    const subtitle = deviceSubtitle(device);
    return (
      <TightStack>
        <Text weight="semibold">{deviceTitle(device)}</Text>
        {subtitle?.kind === "machine" && (
          <MachineText type="supporting" color="secondary">{subtitle.value}</MachineText>
        )}
        {subtitle?.kind === "missing_serial" && (
          <Text type="supporting" color="secondary">{t("providers.common.missingSerial")}</Text>
        )}
      </TightStack>
    );
  };

  const platformCell = (device: JumpcloudDiskEncryptionDevice) => (
    <Text>{devicePlatformText(device)}</Text>
  );

  const keyCell = (device: JumpcloudDiskEncryptionDevice) => (
    device.platform === "linux" || device.keyPresent === null
      ? <Text color="secondary">{deviceKeyText(device)}</Text>
      : <Text>{deviceKeyText(device)}</Text>
  );

  const contactCell = (device: JumpcloudDiskEncryptionDevice) => (
    <TightStack>
      {device.lastContact ? <DateText value={device.lastContact} withTime /> : <Text color="secondary">{t("providers.common.never")}</Text>}
      {device.active === false && <Text type="supporting" color="secondary">{t("providers.jumpcloud.offline")}</Text>}
    </TightStack>
  );

  const standingCell = (device: JumpcloudDiskEncryptionDevice) => (
    <LifecycleText kind="jumpcloud_disk_encryption" state={device.standing} />
  );

  const narrowColumns: TableColumn<JumpcloudDiskEncryptionDevice>[] = [{
    key: "systemId",
    header: t("providers.common.computer"),
    width: proportional(1),
    renderCell: (device) => {
      const subtitle = deviceSubtitle(device);
      return (
        <TightStack>
          <Text weight="semibold">{deviceTitle(device)}</Text>
          <InlineFacts
            items={[
              subtitle?.kind === "machine"
                ? <MachineText type="supporting" color="secondary">{subtitle.value}</MachineText>
                : subtitle?.kind === "missing_serial"
                  ? t("providers.common.missingSerial")
                  : null,
              devicePlatformText(device),
              device.platform === "linux" || device.keyPresent !== null ? deviceKeyText(device) : null,
              device.lastContact ? <>{t("providers.jumpcloud.lastContact")} <DateText value={device.lastContact} withTime /></> : t("providers.jumpcloud.neverContacted"),
              device.active === false ? t("providers.jumpcloud.offline") : null,
            ]}
          />
          {standingCell(device)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<JumpcloudDiskEncryptionDevice>[] = [
    { key: "systemId", header: t("providers.common.computer"), width: proportional(1.5, { minWidth: 0 }), renderCell: computerCell },
    { key: "platform", header: t("providers.jumpcloud.platform"), width: proportional(1.1, { minWidth: 0 }), renderCell: platformCell },
    { key: "keyPresent", header: t("providers.common.recoveryKey"), width: proportional(0.9, { minWidth: 0 }), renderCell: keyCell },
    { key: "lastContact", header: t("providers.jumpcloud.lastContact"), width: proportional(1.1, { minWidth: 0 }), renderCell: contactCell },
    { key: "standing", header: t("providers.common.diskEncryption"), width: proportional(1.2, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.jumpcloud.jumpcloudManagedComputers")}
      data={devices}
      idKey="systemId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
