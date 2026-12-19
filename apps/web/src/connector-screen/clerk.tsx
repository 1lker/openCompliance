import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { ResultRegion, tokenFailures, type ResultRow } from "./accounts";

type Connection = components["schemas"]["ClerkConnection"];
type Member = components["schemas"]["ClerkMemberResult"];

const RULE_ID = "clerk.admin-mfa";
const TOKEN_FILE = "OPEN_COMPLIANCE_CLERK_SECRET_KEY_FILE";

const ORDER: Record<Member["standing"], number> = {
  no_two_factor: 0, not_reported: 1, two_factor: 2,
};

function row(member: Member): ResultRow {
  return {
    id: member.memberId,
    name: member.name?.trim() || member.memberId,
    identifier: member.name ? member.memberId : null,
    detail: member.role,
    inScope: member.outcome !== null,
    order: ORDER[member.standing],
    standing: <LifecycleText kind="connector_account" state={member.standing} />,
  };
}

function Details({ connection, run, settingsNamedFor }: {
  connection: Connection;
  run: NonNullable<Connection["latestRun"]> | null;
  settingsNamedFor: ReadonlySet<string>;
}) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  // A customers-only instance judges no one: its reason replaces the figures and the list.
  const notApplicable = assessment?.outcome === "not_applicable";
  return (
    <ResultRegion
      provider="clerk"
      title={t("connections.clerkAdmins")}
      ruleId={RULE_ID}
      disconnected={connection.disconnected}
      parameters={[]}
      resultNamed={settingsNamedFor.has(RULE_ID) && (assessment?.missingParameters.length ?? 0) > 0}
      assessment={assessment}
      rows={(assessment?.members ?? []).map(row)}
      figuresLabel={t("connections.twoFactorLatest")}
      figures={assessment && !notApplicable ? [
        { label: t("connections.withTwoFactor"), value: assessment.passing, of: assessment.inScope, unit: t("connections.memberUnit"), bar: true, always: true },
        { label: t("connections.withoutTwoFactor"), value: assessment.failing },
        { label: t("connections.undecided"), value: assessment.undecided },
      ] : []}
      nameHeader={t("connections.account")}
      detailHeader={t("connections.role")}
      unreadText={t("connections.membersFailed")}
      emptyText={notApplicable ? assessment?.reason ?? "" : t("connections.clerkEmpty")}
    />
  );
}

export const clerkScreen: ConnectorScreenDefinition<Connection> = {
  provider: "clerk",
  view: "clerk",
  path: "/api/connectors/clerk",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.clerkRule" }],
  targetId: (connection) => connection.target,
  accountFacts: (connection) => [
    { label: translate("connections.clerkInstance"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.clerkSetup"); },
    get connectedDescription() { return translate("connections.clerkSetup"); },
    get refusedAdvice() { return translate("connections.clerkRefused"); },
  },
  get consequence() { return translate("connections.clerkRequired"); },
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
  failures: tokenFailures(() => providerDisplay.clerk.label),
  secretSetting: TOKEN_FILE,
  parameterNames: {
    get staff_organizations() { return translate("connections.clerkStaffOrganizations"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
  Details,
};
