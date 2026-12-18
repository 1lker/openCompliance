import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { isAuthError } from "../shared/apiError";
import { changeSetting } from "../test-catalog/settings";
import { changesSettings } from "../test-catalog/TestSettings";
import { useActionToast } from "../ui/feedback";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { ResultRegion, tokenFailures, type ResultRow } from "./accounts";
import { listText } from "./parts";

type Connection = components["schemas"]["NotionConnection"];
type Member = components["schemas"]["NotionMemberResult"];

const RULE_ID = "notion.members-allowed-domains";
const TOKEN_FILE = "OPEN_COMPLIANCE_NOTION_TOKEN_FILE";

const ORDER: Record<Member["standing"], number> = {
  other_domain: 0, no_email: 1, not_decided: 2, allowed_domain: 3, bot: 4,
};

function row(member: Member): ResultRow {
  return {
    id: member.memberId,
    name: member.name?.trim() || member.email?.trim() || translate("connections.accountId", { id: member.memberId }),
    identifier: member.email,
    detail: null,
    inScope: member.outcome !== null,
    order: ORDER[member.standing],
    standing: <LifecycleText kind="connector_account" state={member.standing} />,
  };
}

/** The email domain most members use, offered while the allowed domains are not set: the usual answer in one press. */
function commonDomain(members: readonly Member[]): string | null {
  const counts = new Map<string, number>();
  for (const member of members) {
    const domain = member.email?.trim().toLowerCase().split("@")[1];
    if (domain) counts.set(domain, (counts.get(domain) ?? 0) + 1);
  }
  let best: string | null = null;
  for (const [domain, count] of counts) if (best === null || count > (counts.get(best) ?? 0)) best = domain;
  return best;
}

function UseDomain({ domain }: { domain: string }) {
  const { t } = useTranslation("workspace-admin");
  const { access, onAccessChange } = useWorkspaceRoute();
  const toast = useActionToast();
  const [state, setState] = useState<"idle" | "busy" | "done">("idle");
  if (!access || !changesSettings(access) || state === "done") return null;
  const apply = async () => {
    setState("busy");
    try {
      await changeSetting(access, RULE_ID, "allowed_email_domains", { state: "operator", value: { kind: "names", names: [domain] } });
      setState("done");
      toast.done(t("connections.domainSet", { domain }));
    } catch (failure) {
      setState("idle");
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      toast.failed(t("connections.domainSetFailed"));
    }
  };
  return <Button variant="secondary" label={t("connections.useDomain", { domain })} isDisabled={state === "busy"} onClick={() => void apply()} />;
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  const domain = connection.parameters.allowedEmailDomains.length === 0 ? commonDomain(assessment?.members ?? []) : null;
  return (
    <ResultRegion
      provider="notion"
      title={t("connections.members")}
      ruleId={RULE_ID}
      disconnected={connection.disconnected}
      parameters={[
        { label: t("connections.allowedDomains"), value: connection.parameters.allowedEmailDomains.length > 0 ? listText(connection.parameters.allowedEmailDomains) : t("connections.notSet") },
      ]}
      assessment={assessment}
      rows={(assessment?.members ?? []).map(row)}
      figuresLabel={t("connections.domainsLatest")}
      figures={assessment ? [
        { label: t("connections.onAllowedDomains"), value: assessment.passing, of: assessment.inScope, unit: t("connections.memberUnit"), bar: true, always: true },
        { label: t("connections.onOtherDomains"), value: assessment.failing },
        { label: t("connections.undecided"), value: assessment.undecided },
      ] : []}
      nameHeader={t("connections.account")}
      detailHeader={null}
      unreadText={t("connections.membersFailed")}
      emptyText={t("connections.noMembers")}
      suggestion={domain ? <UseDomain domain={domain} /> : null}
    />
  );
}

export const notionScreen: ConnectorScreenDefinition<Connection> = {
  provider: "notion",
  view: "notion",
  path: "/api/connectors/notion",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.notionRule" }],
  targetId: (connection) => connection.target,
  accountFacts: (connection) => [
    { label: translate("connections.notionWorkspace"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.notionSetup"); },
    get connectedDescription() { return translate("connections.tokenAccess"); },
    get refusedAdvice() { return translate("connections.notionRefused"); },
  },
  get consequence() { return translate("connections.notionRequired"); },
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
        ? translate("connections.domainsSummary", { number: formatInlineCount(assessment.passing), total: formatInlineCount(assessment.inScope) })
        : null,
    };
  },
  failures: tokenFailures(() => providerDisplay.notion.label),
  secretSetting: TOKEN_FILE,
  parameterNames: {
    get allowedEmailDomains() { return translate("connections.allowedDomains"); },
    get allowed_email_domains() { return translate("connections.allowedDomains"); },
  },
  get unsetParameterAdvice() { return translate("connections.notionUnset"); },
  Details,
};
