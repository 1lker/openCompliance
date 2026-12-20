import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { ResultRegion, tokenFailures, type ResultRow } from "./accounts";

type Connection = components["schemas"]["DopplerConnection"];
type Run = NonNullable<Connection["latestRun"]>;
type Member = components["schemas"]["DopplerMemberResult"];

const MFA_RULE = "doppler.member-mfa";
const TOKENS_RULE = "doppler.service-account-tokens";
const TOKEN_FILE = "OPEN_COMPLIANCE_DOPPLER_AUDIT_TOKEN_FILE";

const ORDER: Record<Member["standing"], number> = {
  no_two_factor: 0, not_reported: 1, two_factor: 2, sso: 3,
};

/** Doppler's workplace roles, as its API names them; any other role is shown as Doppler sent it. */
const ROLES = ["owner", "admin", "collaborator", "viewer", "no_access"] as const;

function roleText(role: string): string {
  const known = ROLES.find((item) => item === role);
  return known ? translate(`connections.dopplerRole.${known}`) : role;
}

function row(member: Member): ResultRow {
  return {
    id: member.memberId,
    name: member.name?.trim() || member.email,
    identifier: member.name?.trim() ? member.email : null,
    detail: roleText(member.role),
    inScope: true,
    order: ORDER[member.standing],
    standing: <LifecycleText kind="connector_account" state={member.standing} />,
  };
}

function assessmentOf(run: Run | null, ruleId: string) {
  return run?.results.find(({ assessment }) => assessment.ruleId === ruleId) ?? null;
}

/** Whether the workplace has the setting on, as the latest run read it. */
function setting(value: boolean | null | undefined): string {
  if (value === null || value === undefined) return translate("connections.unavailable");
  return value ? translate("connections.dopplerOn") : translate("connections.off");
}

function Details({ connection, run }: { connection: Connection; run: Run | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = assessmentOf(run, MFA_RULE)?.assessment ?? null;
  return (
    <ResultRegion
      provider="doppler"
      title={t("connections.members")}
      ruleId={MFA_RULE}
      disconnected={connection.disconnected}
      parameters={[]}
      hasSettings={false}
      assessment={assessment}
      rows={(assessment?.members ?? []).map(row)}
      figuresLabel={t("connections.twoFactorLatest")}
      figures={assessment ? [
        { label: t("connections.withTwoFactor"), value: assessment.passing, of: assessment.inScope, unit: t("connections.memberUnit"), bar: true, always: true },
        // The same words as the members' standing chips, short enough to stay on one line at 360 px.
        { label: t("lifecycle.connector_account.no_two_factor"), value: assessment.failing },
        { label: t("connections.notReported"), value: assessment.undecided },
      ] : []}
      nameHeader={t("connections.account")}
      detailHeader={t("connections.role")}
      unreadText={t("connections.membersFailed")}
      emptyText={t("connections.noMembers")}
    />
  );
}

export const dopplerScreen: ConnectorScreenDefinition<Connection> = {
  provider: "doppler",
  view: "doppler",
  path: "/api/connectors/doppler",
  tests: [
    { ruleId: MFA_RULE, titleKey: "connections.dopplerMfaRule" },
    { ruleId: TOKENS_RULE, titleKey: "connections.dopplerTokensRule" },
  ],
  targetId: (connection) => connection.target,
  exactTarget: true,
  accountFacts: (connection) => [
    { label: translate("connections.dopplerWorkplace"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
    ...(connection.workplace ? [
      { label: translate("connections.dopplerSaml"), value: setting(connection.workplace.samlEnabled) },
      { label: translate("connections.dopplerScim"), value: setting(connection.workplace.scimEnabled) },
    ] : []),
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.dopplerSetup"); },
    get connectedDescription() { return translate("connections.dopplerSetup"); },
    get refusedAdvice() { return translate("connections.dopplerRefused"); },
  },
  get consequence() { return translate("connections.dopplerRequired"); },
  runResult: (run, ruleId) => {
    const result = assessmentOf(run, ruleId);
    if (!result) return null;
    const { assessment, checkId } = result;
    const read = assessment.coverage !== "unknown" && assessment.inScope > 0;
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      checkId,
      // The member counts already stand in the Members region below; say them once.
      summary: read && ruleId === TOKENS_RULE
        ? translate("connections.dopplerTokensSummary", { number: formatInlineCount(assessment.passing), total: formatInlineCount(assessment.inScope) })
        : null,
    };
  },
  failures: tokenFailures(() => providerDisplay.doppler.label),
  secretSetting: TOKEN_FILE,
  parameterNames: {
    get maxIdleDays() { return translate("connections.dopplerIdle"); },
    get max_idle_days() { return translate("connections.dopplerIdle"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
  Details,
};
