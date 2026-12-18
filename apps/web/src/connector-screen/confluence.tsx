import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { ResultRegion, tokenFailures, type ResultRow } from "./accounts";
import { listText } from "./parts";

type Connection = components["schemas"]["ConfluenceConnection"];
type Space = components["schemas"]["ConfluenceSpaceResult"];

const RULE_ID = "confluence.no-anonymous-space-access";
const TOKEN_FILE = "OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE";

const ORDER: Record<Space["standing"], number> = { anonymous: 0, not_read: 1, restricted: 2, excluded: 3 };

function row(space: Space): ResultRow {
  return {
    id: space.spaceId,
    name: space.name?.trim() || space.key?.trim() || translate("connections.spaceId", { id: space.spaceId }),
    identifier: space.key,
    detail: space.kind,
    inScope: space.outcome !== null,
    order: ORDER[space.standing],
    standing: <LifecycleText kind="confluence_space" state={space.standing} />,
  };
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  return (
    <ResultRegion
      provider="confluence"
      title={t("connections.spaces")}
      ruleId={RULE_ID}
      disconnected={connection.disconnected}
      parameters={[
        { label: t("connections.excludedSpaces"), value: listText(connection.parameters.excludedSpaces) },
      ]}
      assessment={assessment}
      rows={(assessment?.spaces ?? []).map(row)}
      figuresLabel={t("connections.anonymousLatest")}
      figures={assessment ? [
        { label: t("connections.signInRequired"), value: assessment.passing, of: assessment.inScope, unit: t("connections.spaceUnit"), bar: true, always: true },
        { label: t("connections.openToAnonymous"), value: assessment.failing },
        { label: t("connections.undecided"), value: assessment.undecided },
      ] : []}
      nameHeader={t("connections.space")}
      detailHeader={t("connections.type")}
      unreadText={t("connections.spacesFailed")}
      emptyText={t("connections.noSpaces")}
    />
  );
}

export const confluenceScreen: ConnectorScreenDefinition<Connection> = {
  provider: "confluence",
  view: "confluence",
  path: "/api/connectors/confluence",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.confluenceRule" }],
  targetId: (connection) => connection.target,
  accountFacts: (connection) => [
    { label: translate("connections.site"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.confluenceSetup"); },
    get connectedDescription() { return translate("connections.tokenAccess"); },
    get refusedAdvice() { return translate("connections.confluenceRefused"); },
  },
  get consequence() { return translate("connections.confluenceRequired"); },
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
        ? translate("connections.spacesSummary", { number: formatInlineCount(assessment.passing), total: formatInlineCount(assessment.inScope) })
        : null,
    };
  },
  failures: tokenFailures(() => providerDisplay.confluence.label),
  secretSetting: TOKEN_FILE,
  parameterNames: {
    get excludedSpaces() { return translate("connections.excludedSpaces"); },
    get excluded_spaces() { return translate("connections.excludedSpaces"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
  Details,
};
