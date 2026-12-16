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
  return type === "person" ? "Person" : type === "unset" ? "Type not set" : "Service";
}

function UsersTable({ users }: { users: readonly User[] }) {
  const roles = (user: User) => (
    user.adminRoles.length > 0 ? user.adminRoles.join(", ") : null
  );
  const login = (user: User) => (user.lastLoginAt ? <DateText value={user.lastLoginAt} withTime /> : null);
  const standing = (user: User) => <LifecycleText kind="snowflake_user" state={user.standing} />;
  const columns: TableColumn<User>[] = [
    { key: "userId", header: "User", width: proportional(1.5, { minWidth: 0 }), renderCell: (user) => <NamedCell name={user.name} id={user.email ?? user.loginName} /> },
    { key: "userType", header: "Type", width: proportional(0.7, { minWidth: 0 }), renderCell: (user) => userTypeText(user.userType) },
    { key: "adminRoles", header: "Admin roles", width: proportional(1.1, { minWidth: 0 }), renderCell: (user) => roles(user) ?? <Quiet>None</Quiet> },
    { key: "lastLoginAt", header: "Last sign-in", width: proportional(1.1, { minWidth: 0 }), renderCell: (user) => login(user) ?? <Quiet>Never</Quiet> },
    { key: "standing", header: "Sign-in protection", width: proportional(1.2, { minWidth: 0 }), renderCell: standing },
  ];
  const narrowColumns: TableColumn<User>[] = [{
    key: "userId", header: "User", width: proportional(1),
    renderCell: (user) => (
      <TightStack>
        <Text weight="semibold">{user.name}</Text>
        <InlineFacts
          items={[
            <MachineText key="login" type="supporting" color="secondary">{user.email ?? user.loginName}</MachineText>,
            userTypeText(user.userType),
            roles(user),
            user.lastLoginAt ? <>Signed in <DateText value={user.lastLoginAt} withTime /></> : null,
          ]}
        />
        {standing(user)}
      </TightStack>
    ),
  }];
  return <RegisterTable kind="log" aria-label="Snowflake users" data={users} idKey="userId" columns={columns} narrowColumns={narrowColumns} />;
}

function Details({ connection, run }: { connection: Connection; run: Run | null }) {
  const users = (run?.users ?? [])
    .filter((user) => user.standing !== "disabled_or_deleted")
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || a.name.localeCompare(b.name, "en"));
  const adminHolders = run?.adminHolders.filter((holder) => holder.active).length ?? 0;
  return (
    <RunRegion
      provider="snowflake"
      title="Users"
      ruleId={LEAVERS_RULE_ID}
      hasRun={run !== null}
      disconnected={connection.disconnected}
      parameters={[
        { label: "Leaver grace days", value: daysText(connection.parameters.leaverGraceDays) },
        { label: "Maximum people roster age", value: daysText(connection.parameters.maxRosterAgeDays) },
      ]}
    >
      {run && (!run.complete && run.totalUsers === 0 ? (
        <Quiet>Snowflake users could not be read in the latest run.</Quiet>
      ) : (
        <>
          <RunFigures
            label="Sign-in protection in the latest run"
            figures={[
              { label: "MFA or single sign-on", value: run.mfaOrSsoUsers, of: run.activeHumanUsers, unit: "active people", bar: true, always: true },
              { label: "Without either", value: run.failingUsers },
              { label: "Admin role holders", value: adminHolders },
            ]}
          />
          {users.length > 0 ? <UsersTable users={users} /> : <Quiet>No active users in the latest run.</Quiet>}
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
    { ruleId: MFA_RULE_ID, title: "Every active Snowflake user has MFA or single sign-on" },
    { ruleId: LEAVERS_RULE_ID, title: "Snowflake accounts of people who left are disabled" },
  ],
  targetId: (connection) => connection.account,
  accountFacts: (connection) => [
    { label: "Account", value: connection.account ? <MachineText>{connection.account}</MachineText> : "Not available" },
    ...(connection.user ? [{ label: "Service user", value: <MachineText>{connection.user}</MachineText> }] : []),
    ...(connection.role ? [{ label: "Role", value: <MachineText>{connection.role}</MachineText> }] : []),
    ...(connection.warehouse ? [{ label: "Warehouse", value: <MachineText>{connection.warehouse}</MachineText> }] : []),
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: ["grant", "grants"],
    setupDescription:
      "Create a service user with a read-only role that holds the three SNOWFLAKE database roles below and USAGE on one warehouse. Never grant ACCOUNTADMIN, warehouse MODIFY or OPERATE, or SELECT on any table.",
    connectedDescription:
      "What the service user's role must hold, and whether the latest run found each one. It reads only account usage views, never your tables.",
    refusedAdvice:
      "Both tests record insufficient evidence until the service user's role holds every database role listed under Access.",
  },
  consequence:
    "Snowflake sign-in protection and leaver checks cannot run until an administrator connects a Snowflake account with a read-only key-pair service user.",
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
        ? `${run.mfaOrSsoUsers} of ${run.activeHumanUsers} active people protected`
        : null,
    };
  },
  failures: {
    key_unreadable: {
      title: "The private key file could not be read",
      description: "Nothing was read. Check that the private key file on the server is a readable PEM file, then run again.",
    },
    authentication_failed: {
      title: "Snowflake refused the key pair",
      description: "Nothing was read. Confirm the service user still has this key's public half and its default role, then run again.",
    },
    rate_limited: {
      title: "Snowflake limited the requests",
      description: "The run stopped before every view was read. Run again later.",
    },
    unavailable: {
      title: "Snowflake could not be reached",
      description: "Nothing was read. Confirm the account identifier and that the warehouse can resume, then run again.",
    },
  },
  secretSetting: "OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE",
  parameterNames: {
    leaver_grace_days: "Leaver grace days",
    leaverGraceDays: "Leaver grace days",
    max_roster_age_days: "Maximum people roster age",
    maxRosterAgeDays: "Maximum people roster age",
  },
  unsetParameterAdvice: "The leavers test records insufficient evidence until it is set.",
  Details,
};
