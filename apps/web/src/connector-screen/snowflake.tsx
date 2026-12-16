import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { Trans, useTranslation } from "react-i18next";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { components } from "../generated/schema";
import { DateText } from "../ui/DateText";
import { InlineFacts, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { ConnectorScreenDefinition } from "./definition";
import { daysText, NamedCell, Quiet, RunFigures, RunRegion } from "./parts";

type Connection = components["schemas"]["SnowflakeConnection"];
type Run = NonNullable<Connection["latestRun"]>;
type User = components["schemas"]["SnowflakeEvaluatedUser"];

const MFA_RULE_ID = "snowflake.users-mfa-or-sso";
const LEAVERS_RULE_ID = "snowflake.leavers-disabled";

const ORDER: Record<User["standing"], number> = {
  mfa_and_sso_off: 0, mfa_bypassed: 1, mfa_on: 2, sso_verified: 3, service_account: 4, disabled_or_deleted: 5,
};

function userTypeText(type: User["userType"]): string {
  if (typeof type !== "string") return type.other;
  return type === "person" ? translate("connections.person") : type === "unset" ? translate("connections.typeUnset") : translate("connections.service");
}

function UsersTable({ users }: { users: readonly User[] }) {
  const { t } = useTranslation("workspace-admin");
  const roles = (user: User) => (
    user.adminRoles.length > 0 ? user.adminRoles.join(", ") : null
  );
  const login = (user: User) => (user.lastLoginAt ? <DateText value={user.lastLoginAt} withTime /> : null);
  const standing = (user: User) => <LifecycleText kind="snowflake_user" state={user.standing} />;
  const columns: TableColumn<User>[] = [
    { key: "userId", header: t("connections.user"), width: proportional(1.5, { minWidth: 0 }), renderCell: (user) => <NamedCell name={user.name} id={user.email ?? user.loginName} /> },
    { key: "userType", header: t("connections.type"), width: proportional(0.7, { minWidth: 0 }), renderCell: (user) => userTypeText(user.userType) },
    { key: "adminRoles", header: t("connections.adminRoles"), width: proportional(1.1, { minWidth: 0 }), renderCell: (user) => roles(user) ?? <Quiet>{t("connections.none")}</Quiet> },
    { key: "lastLoginAt", header: t("connections.lastLogin"), width: proportional(1.1, { minWidth: 0 }), renderCell: (user) => login(user) ?? <Quiet>{t("connections.never")}</Quiet> },
    { key: "standing", header: t("connections.loginProtection"), width: proportional(1.2, { minWidth: 0 }), renderCell: standing },
  ];
  const narrowColumns: TableColumn<User>[] = [{
    key: "userId", header: t("connections.user"), width: proportional(1),
    renderCell: (user) => (
      <TightStack>
        <Text weight="semibold">{user.name}</Text>
        <InlineFacts
          items={[
            <MachineText key="login" type="supporting" color="secondary">{user.email ?? user.loginName}</MachineText>,
            userTypeText(user.userType),
            roles(user),
            user.lastLoginAt ? <Trans ns="workspace-admin" i18nKey="connections.loginDate" components={{ date: <DateText value={user.lastLoginAt} withTime /> }} /> : null,
          ]}
        />
        {standing(user)}
      </TightStack>
    ),
  }];
  return <RegisterTable kind="log" aria-label={t("connections.snowflakeUsers")} data={users} idKey="userId" columns={columns} narrowColumns={narrowColumns} />;
}

function Details({ connection, run }: { connection: Connection; run: Run | null }) {
  const { t } = useTranslation("workspace-admin");
  const users = (run?.users ?? [])
    .filter((user) => user.standing !== "disabled_or_deleted")
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || a.name.localeCompare(b.name, "en"));
  const adminHolders = run?.adminHolders.filter((holder) => holder.active).length ?? 0;
  return (
    <RunRegion
      provider="snowflake"
      title={t("connections.users")}
      ruleId={LEAVERS_RULE_ID}
      hasRun={run !== null}
      disconnected={connection.disconnected}
      parameters={[
        { label: t("connections.grace"), value: daysText(connection.parameters.leaverGraceDays) },
        { label: t("connections.maxAge"), value: daysText(connection.parameters.maxRosterAgeDays) },
      ]}
    >
      {run && (!run.complete && run.totalUsers === 0 ? (
        <Quiet>{t("connections.usersFailed")}</Quiet>
      ) : (
        <>
          <RunFigures
            label={t("connections.loginLatest")}
            figures={[
              { label: t("connections.mfa"), value: run.mfaOrSsoUsers, of: run.activeHumanUsers, unit: t("connections.activePeople"), bar: true, always: true },
              { label: t("connections.neither"), value: run.failingUsers },
              { label: t("connections.admins"), value: adminHolders },
            ]}
          />
          {users.length > 0 ? <UsersTable users={users} /> : <Quiet>{t("connections.noUsers")}</Quiet>}
        </>
      ))}
    </RunRegion>
  );
}

export const snowflakeScreen: ConnectorScreenDefinition<Connection> = {
  provider: "snowflake",
  view: "snowflake",
  path: "/api/connectors/snowflake",
  tests: [
    { ruleId: MFA_RULE_ID, get title() { return translate("connections.snowflakeMfa"); } },
    { ruleId: LEAVERS_RULE_ID, get title() { return translate("connections.snowflakeLeavers"); } },
  ],
  targetId: (connection) => connection.account,
  accountFacts: (connection) => [
    { label: translate("connections.account"), value: connection.account ? <MachineText>{connection.account}</MachineText> : translate("connections.unavailable") },
    ...(connection.user ? [{ label: translate("connections.serviceUser"), value: <MachineText>{connection.user}</MachineText> }] : []),
    ...(connection.role ? [{ label: translate("connections.role"), value: <MachineText>{connection.role}</MachineText> }] : []),
    ...(connection.warehouse ? [{ label: translate("connections.warehouse"), value: <MachineText>{connection.warehouse}</MachineText> }] : []),
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "grant",
    get setupDescription() { return translate("connections.snowflakeSetup"); },
    get connectedDescription() { return translate("connections.snowflakeAccess"); },
    get refusedAdvice() { return translate("connections.snowflakeRefused"); },
  },
  get consequence() { return translate("connections.snowflakeRequired"); },
  runResult: (run, ruleId) => {
    const test = run.tests.find((item) => item.ruleId === ruleId);
    if (!test) return null;
    return {
      outcome: test.outcome,
      coverage: test.coverage,
      coverageReasons: test.coverageReasons,
      missingParameters: test.missingParameters,
      checkId: test.checkId,
      summary: ruleId === MFA_RULE_ID && test.coverage !== "unknown" && run.activeHumanUsers > 0
        ? translate("connections.protectedSummary", { number: formatInlineCount(run.mfaOrSsoUsers), total: formatInlineCount(run.activeHumanUsers) })
        : null,
    };
  },
  failures: {
    key_unreadable: {
      get title() { return translate("connections.privateKey"); },
      get description() { return translate("connections.privateKeyHint"); },
    },
    authentication_failed: {
      get title() { return translate("connections.snowflakeDenied"); },
      get description() { return translate("connections.snowflakeDeniedHint"); },
    },
    rate_limited: {
      get title() { return translate("connections.snowflakeLimited"); },
      get description() { return translate("connections.viewsIncomplete"); },
    },
    unavailable: {
      get title() { return translate("connections.snowflakeOffline"); },
      get description() { return translate("connections.snowflakeOfflineHint"); },
    },
  },
  secretSetting: "OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE",
  parameterNames: {
    get leaver_grace_days() { return translate("connections.grace"); },
    get leaverGraceDays() { return translate("connections.grace"); },
    get max_roster_age_days() { return translate("connections.maxAge"); },
    get maxRosterAgeDays() { return translate("connections.maxAge"); },
  },
  get unsetParameterAdvice() { return translate("connections.leaversUnset"); },
  Details,
};
