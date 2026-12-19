import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { ResultRegion, tokenFailures, type ResultRow } from "./accounts";
import { listText } from "./parts";

type Connection = components["schemas"]["ZendeskConnection"];
type Member = components["schemas"]["ZendeskMemberResult"];

const RULE_ID = "zendesk.team-members-two-factor";

const ORDER: Record<Member["standing"], number> = {
  no_two_factor: 0, not_reported: 1, two_factor: 2, suspended: 3, excluded: 4,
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
      provider="zendesk"
      title={t("connections.members")}
      ruleId={RULE_ID}
      disconnected={connection.disconnected}
      parameters={[
        { label: t("connections.excludedAccounts"), value: listText(connection.parameters.excludedMembers) },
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

export const zendeskScreen: ConnectorScreenDefinition<Connection> = {
  provider: "zendesk",
  view: "zendesk",
  path: "/api/connectors/zendesk",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.zendeskRule" }],
  targetId: (connection) => connection.target,
  accountFacts: (connection) => [
    { label: translate("connections.account"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.zendeskSetup"); },
    get connectedDescription() { return translate("connections.zendeskAccess"); },
    get refusedAdvice() { return translate("connections.zendeskRefused"); },
  },
  get consequence() { return translate("connections.zendeskRequired"); },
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
  failures: {
    ...tokenFailures(() => providerDisplay.zendesk.label),
    secret_unreadable: {
      get title() { return translate("connections.zendeskUnreadable"); },
      get description() { return translate("connections.zendeskRetry"); },
    },
    token_refused: {
      get title() { return translate("connections.refused", { label: providerDisplay.zendesk.label }); },
      get description() { return translate("connections.zendeskRetry"); },
    },
  },
  secretSetting: "OPEN_COMPLIANCE_ZENDESK_CLIENT_SECRET_FILE / OPEN_COMPLIANCE_ZENDESK_API_TOKEN_FILE",
  parameterNames: {
    get excludedMembers() { return translate("connections.excludedAccounts"); },
    get excluded_members() { return translate("connections.excludedAccounts"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
  Details,
};
