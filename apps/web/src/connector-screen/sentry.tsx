import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { ResultRegion, tokenFailures, type ResultRow } from "./accounts";
import { listText } from "./parts";

type Connection = components["schemas"]["SentryConnection"];
type Member = components["schemas"]["SentryMemberResult"];

const RULE_ID = "sentry.members-two-factor";
const TOKEN_FILE = "OPEN_COMPLIANCE_SENTRY_AUTH_TOKEN_FILE";

const ORDER: Record<Member["standing"], number> = {
  no_two_factor: 0, sso_unconfirmed: 1, not_reported: 2, two_factor: 3, sso: 4, invited: 5, excluded: 6,
};

function row(member: Member): ResultRow {
  return {
    id: member.memberId,
    name: member.name?.trim() || member.email?.trim() || translate("connections.accountId", { id: member.memberId }),
    identifier: member.email,
    detail: member.role,
    inScope: member.outcome !== null,
    order: ORDER[member.standing],
    standing: <LifecycleText kind="connector_account" state={member.standing} />,
  };
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  return (
    <ResultRegion
      provider="sentry"
      title={t("connections.members")}
      ruleId={RULE_ID}
      disconnected={connection.disconnected}
      parameters={[
        { label: t("connections.excludedAccounts"), value: listText(connection.parameters.excludedMembers) },
        { label: t("connections.ssoMfa"), value: connection.parameters.ssoEnforcesMfa ? t("connections.confirmed") : t("connections.notConfirmed") },
      ]}
      assessment={assessment}
      rows={(assessment?.members ?? []).map(row)}
      figuresLabel={t("connections.twoFactorLatest")}
      figures={assessment ? [
        { label: t("connections.withTwoFactor"), value: assessment.passing, of: assessment.inScope, unit: t("connections.memberUnit"), bar: true, always: true },
        { label: t("connections.withoutTwoFactor"), value: assessment.failing },
        { label: t("connections.undecided"), value: assessment.undecided },
      ] : []}
      nameHeader={t("connections.account")}
      detailHeader={t("connections.role")}
      unreadText={t("connections.membersFailed")}
      emptyText={t("connections.noMembers")}
    />
  );
}

export const sentryScreen: ConnectorScreenDefinition<Connection> = {
  provider: "sentry",
  view: "sentry",
  path: "/api/connectors/sentry",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.sentryRule" }],
  targetId: (connection) => connection.target,
  accountFacts: (connection) => [
    { label: translate("connections.organization"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.sentrySetup"); },
    get connectedDescription() { return translate("connections.tokenAccess"); },
    get refusedAdvice() { return translate("connections.sentryRefused"); },
  },
  get consequence() { return translate("connections.sentryRequired"); },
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
        ? translate("connections.twoFactorSummary", { number: formatInlineCount(assessment.passing), total: formatInlineCount(assessment.inScope) })
        : null,
    };
  },
  failures: tokenFailures(() => providerDisplay.sentry.label),
  secretSetting: TOKEN_FILE,
  parameterNames: {
    get excludedMembers() { return translate("connections.excludedAccounts"); },
    get excluded_members() { return translate("connections.excludedAccounts"); },
    get ssoEnforcesMfa() { return translate("connections.ssoMfa"); },
    get sso_enforces_mfa() { return translate("connections.ssoMfa"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
  Details,
};
