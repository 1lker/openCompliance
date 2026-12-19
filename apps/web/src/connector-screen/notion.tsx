import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { useMutation, useQueryClient } from "@tanstack/react-query";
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
import { connectorQueryKeys, type ConnectorScreenDefinition } from "./definition";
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

/** Mail services anyone can sign up to: never an organisation's own domain, so never offered. */
const PUBLIC_MAIL_DOMAINS = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
  "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.net",
  "mail.com", "yandex.com", "yandex.ru", "zoho.com", "fastmail.com", "hey.com", "qq.com", "163.com",
]);

/** The organisation domain most people in scope use, offered while the allowed domains are not set: the usual answer in one press. Bots, members out of scope and public mail services do not count. */
function commonDomain(members: readonly Member[]): string | null {
  const counts = new Map<string, number>();
  for (const member of members) {
    if (member.standing === "bot" || member.outcome === null) continue;
    const domain = member.email?.trim().toLowerCase().split("@")[1];
    if (domain && !PUBLIC_MAIL_DOMAINS.has(domain)) counts.set(domain, (counts.get(domain) ?? 0) + 1);
  }
  let best: string | null = null;
  for (const [domain, count] of counts) if (best === null || count > (counts.get(best) ?? 0)) best = domain;
  return best;
}

function UseDomain({ domain }: { domain: string }) {
  const { t } = useTranslation("workspace-admin");
  const { access } = useWorkspaceRoute();
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const { mutate, isPending } = useMutation({
    mutationFn: () => {
      if (!access) throw new Error("No workspace access");
      return changeSetting(access, RULE_ID, "allowed_email_domains", { state: "operator", value: { kind: "names", names: [domain] } });
    },
    onSuccess: () => {
      toast.done(t("connections.domainSet", { domain }));
      if (!access) return;
      // The connection lists the allowed domains and the catalogue the test's settings: the server derives both from the change.
      const keys = connectorQueryKeys("notion", access);
      void queryClient.invalidateQueries({ queryKey: keys.connection, exact: true });
      void queryClient.invalidateQueries({ queryKey: keys.tests, exact: true });
    },
    onError: (failure) => {
      // The query client sends a refused or expired session down its one path.
      if (isAuthError(failure)) return;
      toast.failed(t("connections.domainSetFailed"));
    },
  });
  if (!access || !changesSettings(access)) return null;
  return <Button variant="secondary" label={t("connections.useDomain", { domain })} isDisabled={isPending} onClick={() => mutate()} />;
}

function Details({ connection, run, settingsNamedFor }: {
  connection: Connection;
  run: NonNullable<Connection["latestRun"]> | null;
  settingsNamedFor: ReadonlySet<string>;
}) {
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
        {
          label: t("connections.allowedDomains"),
          value: connection.parameters.allowedEmailDomains.length > 0 ? listText(connection.parameters.allowedEmailDomains) : t("connections.notSet"),
          isUnset: connection.parameters.allowedEmailDomains.length === 0,
        },
      ]}
      unsetNamed={settingsNamedFor.has(RULE_ID)}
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
