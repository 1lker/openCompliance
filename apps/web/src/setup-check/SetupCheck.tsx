import { formatNumber, i18n } from "../i18n";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import { localizedProbeHint } from "./probeHints";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useId, useState, type ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { useWorkspaceRead, WorkspaceReadsBanner } from "../settings/workspaceReads";
import { DateText } from "../ui/DateText";
import { ContentStack, SettingCode, Facts, Page, Region, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { StatusMark } from "../ui/status/StatusMark";
import "../ui/icons";
import { views } from "../workspace-nav";
import type { ProbeId, ProbeStatus, SetupCheckResult, SetupProbe } from "./transport";
import type { SetupCheckState } from "./useSetupCheck";
import { workspaceHref } from "../routes/paths";
import { ActionLink } from "../ui/layout/ActionLink";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { TextLink } from "../ui/layout/TextLink";

const connectorIds: readonly ProbeId[] = [
  "github_app", "github_workspace", "google_client", "google_workspace", "google_cloud", "azure_connection", "azure_workspace", "aws_account",
  "entra_connection", "entra_workspace", "okta_connection", "okta_workspace", "rippling_connection", "rippling_workspace",
  "jumpcloud_connection", "jumpcloud_workspace", "supabase_connection", "supabase_workspace", "vercel_connection", "vercel_workspace",
  "cloudflare_connection", "cloudflare_workspace", "netlify_connection", "netlify_workspace",
  "render_connection", "render_workspace", "digitalocean_connection", "digitalocean_workspace",
  "mongodb_atlas_connection", "mongodb_atlas_workspace", "intune_connection", "intune_workspace", "jamf_pro_connection", "jamf_pro_workspace",
  "kandji_connection", "kandji_workspace",
  "azure_devops_connection", "azure_devops_workspace", "bitbucket_connection", "bitbucket_workspace", "gitlab_connection", "gitlab_workspace",
  "crowdstrike_falcon_connection", "crowdstrike_falcon_workspace", "microsoft_defender_endpoint_connection", "microsoft_defender_endpoint_workspace",
  "datadog_connection", "datadog_workspace",
  "knowbe4_connection", "knowbe4_workspace",
  "onepassword_connection", "onepassword_workspace",
  "pagerduty_connection", "pagerduty_workspace",
  "bamboohr_connection", "bamboohr_workspace", "deel_connection", "deel_workspace",
  "jira_connection", "jira_workspace", "linear_connection", "linear_workspace",
  "snyk_connection", "snyk_workspace",
  "sophos_central_connection", "sophos_central_workspace",
  "snowflake_connection", "snowflake_workspace",
  "tenable_vm_connection", "tenable_vm_workspace",
  "qualys_vmdr_connection", "qualys_vmdr_workspace",
  "fleet_connection", "fleet_workspace",
  "personio_connection", "personio_workspace",
  "hibob_connection", "hibob_workspace",
  "auth0_connection", "auth0_workspace",
  "tailscale_connection", "tailscale_workspace",
  "sentinelone_connection", "sentinelone_workspace",
  "oci_connection", "oci_workspace",
  "anthropic_connection", "anthropic_workspace",
  "openai_connection", "openai_workspace",
  "clerk_connection", "clerk_workspace", "doppler_connection", "doppler_workspace",
  "hetzner_connection", "hetzner_workspace", "terraform_connection", "terraform_workspace",
  "kubernetes_connection", "kubernetes_workspace",
  "sentry_connection", "sentry_workspace",
  "posthog_connection", "posthog_workspace",
  "notion_connection", "notion_workspace",
  "confluence_connection", "confluence_workspace",
  "zendesk_connection", "zendesk_workspace",
  "prowler_workspace",
];

// The connector each row is about, by the id its mark is under. An id the mark manifest does not know draws the neutral tile.
const connectorMarkIds: Partial<Record<ProbeId, ConnectorProvider | "prowler">> = {
  github_app: "github",
  github_workspace: "github",
  google_client: "google_workspace",
  google_workspace: "google_workspace",
  google_cloud: "google_cloud",
  azure_connection: "azure",
  azure_workspace: "azure",
  aws_account: "aws",
  entra_connection: "entra",
  entra_workspace: "entra",
  okta_connection: "okta",
  okta_workspace: "okta",
  rippling_connection: "rippling",
  rippling_workspace: "rippling",
  jumpcloud_connection: "jumpcloud",
  jumpcloud_workspace: "jumpcloud",
  supabase_connection: "supabase",
  supabase_workspace: "supabase",
  vercel_connection: "vercel",
  vercel_workspace: "vercel",
  cloudflare_connection: "cloudflare",
  cloudflare_workspace: "cloudflare",
  netlify_connection: "netlify",
  netlify_workspace: "netlify",
  render_connection: "render",
  render_workspace: "render",
  digitalocean_connection: "digitalocean",
  digitalocean_workspace: "digitalocean",
  mongodb_atlas_connection: "mongodb_atlas",
  mongodb_atlas_workspace: "mongodb_atlas",
  intune_connection: "intune",
  intune_workspace: "intune",
  jamf_pro_connection: "jamf_pro",
  jamf_pro_workspace: "jamf_pro",
  kandji_connection: "kandji",
  kandji_workspace: "kandji",
  azure_devops_connection: "azure_devops",
  azure_devops_workspace: "azure_devops",
  bitbucket_connection: "bitbucket",
  bitbucket_workspace: "bitbucket",
  gitlab_connection: "gitlab",
  gitlab_workspace: "gitlab",
  crowdstrike_falcon_connection: "crowdstrike_falcon",
  crowdstrike_falcon_workspace: "crowdstrike_falcon",
  microsoft_defender_endpoint_connection: "microsoft_defender_endpoint",
  microsoft_defender_endpoint_workspace: "microsoft_defender_endpoint",
  datadog_connection: "datadog",
  datadog_workspace: "datadog",
  knowbe4_connection: "knowbe4",
  knowbe4_workspace: "knowbe4",
  onepassword_connection: "onepassword",
  onepassword_workspace: "onepassword",
  pagerduty_connection: "pagerduty",
  pagerduty_workspace: "pagerduty",
  bamboohr_connection: "bamboohr",
  bamboohr_workspace: "bamboohr",
  deel_connection: "deel",
  deel_workspace: "deel",
  jira_connection: "jira",
  jira_workspace: "jira",
  linear_connection: "linear",
  linear_workspace: "linear",
  snyk_connection: "snyk",
  snyk_workspace: "snyk",
  sophos_central_connection: "sophos_central",
  sophos_central_workspace: "sophos_central",
  snowflake_connection: "snowflake",
  snowflake_workspace: "snowflake",
  tenable_vm_connection: "tenable_vm",
  tenable_vm_workspace: "tenable_vm",
  qualys_vmdr_connection: "qualys_vmdr",
  qualys_vmdr_workspace: "qualys_vmdr",
  fleet_connection: "fleet",
  oci_connection: "oci",
  anthropic_connection: "anthropic",
  openai_connection: "openai",
  clerk_connection: "clerk",
  doppler_connection: "doppler",
  hetzner_connection: "hetzner",
  terraform_connection: "terraform",
  kubernetes_connection: "kubernetes",
  sentry_connection: "sentry",
  posthog_connection: "posthog",
  notion_connection: "notion",
  confluence_connection: "confluence",
  zendesk_connection: "zendesk",
  fleet_workspace: "fleet",
  personio_connection: "personio",
  personio_workspace: "personio",
  hibob_connection: "hibob",
  hibob_workspace: "hibob",
  auth0_connection: "auth0",
  auth0_workspace: "auth0",
  tailscale_connection: "tailscale",
  tailscale_workspace: "tailscale",
  sentinelone_connection: "sentinelone",
  sentinelone_workspace: "sentinelone",
  oci_workspace: "oci",
  anthropic_workspace: "anthropic",
  openai_workspace: "openai",
  clerk_workspace: "clerk",
  doppler_workspace: "doppler",
  hetzner_workspace: "hetzner",
  terraform_workspace: "terraform",
  kubernetes_workspace: "kubernetes",
  sentry_workspace: "sentry",
  posthog_workspace: "posthog",
  notion_workspace: "notion",
  confluence_workspace: "confluence",
  zendesk_workspace: "zendesk",
  prowler_workspace: "prowler",
};

const groups: readonly { title: string; ids: readonly ProbeId[] }[] = [
  { title: "setup.signIn", ids: ["oidc_discovery", "oidc_acr", "active_operator"] },
  { title: "setup.connectors", ids: connectorIds },
  { title: "setup.endpoint", ids: ["tls_certificate", "evidence_directory", "malware_scanner", "nightly_backup", "clock_skew", "database_role"] },
];

// Deployment items are not compliance checks, so a broken one reads as needing work, never as a failed check.
const itemForms = {
  ok: "done",
  warning: "attention",
  failed: "failure",
  skipped: "plain",
} as const satisfies Record<ProbeStatus, "done" | "plain" | "attention" | "failure">;

// Connector rows use the connector health family; a broken probe is a failing connection, never a failed check.
const connectorHealth: Record<ProbeStatus, ConnectionHealthState> = {
  ok: "verified",
  warning: "degraded",
  failed: "failing",
  skipped: "not_configured",
};

const settingName = /([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)/;
const preflightSetting = /OPEN_COMPLIANCE_PREFLIGHT_[A-Z0-9_]+/;

// A setting name is code that moves to the next line as a whole.
function withSettingNames(text: string): ReactNode[] {
  return text.split(settingName).map((part, index) => (index % 2 === 0
    ? part
    : <SettingCode key={index} value={part} />));
}

function formatFreeMebibytes(mebibytes: number): string {
  if (mebibytes >= 1024 * 1024) {
    return translate("setup.freeTB", { size: formatNumber(mebibytes / (1024 * 1024), { maximumFractionDigits: 1 }) });
  }
  if (mebibytes >= 1024) {
    return translate("setup.freeGB", { size: formatNumber(mebibytes / 1024, { maximumFractionDigits: 1 }) });
  }
  return translate("setup.freeMB", { size: formatNumber(mebibytes) });
}

function formatProbeHint(probe: SetupProbe, isExampleWorkspace: boolean): string | undefined {
  if (probe.id === "oidc_acr" && probe.code === "preview_sign_in") {
    return translate("setup.requiresSso");
  }
  if (!probe.hint) return undefined;
  let text = probe.hint;
  if (probe.status === "ok" && preflightSetting.test(text)) {
    text = text
      .split(/(?<=\.)\s+/)
      .filter((sentence) => !preflightSetting.test(sentence))
      .join(" ")
      .trim();
  }
  const localized = localizedProbeHint(probe, text, isExampleWorkspace);
  if (localized) return localized;
  // Preserve unrecognized diagnostics in full. The legacy substitutions below only reword English.
  if (i18n.language !== "en") return text || undefined;
  if (isExampleWorkspace) {
    text = text.replace(/Sign-in uses preview access/g, translate("setup.exampleSignIn"));
  }
  text = text
    .replace(/Shared installs need OIDC sign-in\./g, translate("setup.requireSso"))
    .replace(/Shared installs\b/g, translate("setup.sharedWorkspaces"))
    .replace(/\bOIDC sign-in\b/g, translate("setup.singleSignOn"))
    .replace(/\bOIDC\b/g, translate("setup.singleSignOn"));
  return text || undefined;
}

function Measurement({ probe }: { probe: SetupProbe }) {
  const { t } = useTranslation("security-operations");
  if (probe.expiresAt) return <Trans ns="security-operations" i18nKey="setup.expiry" components={{ date: <DateText value={probe.expiresAt} /> }} />;
  if (probe.lastBackupAt) return <Trans ns="security-operations" i18nKey="setup.lastBackup" components={{ date: <DateText value={probe.lastBackupAt} withTime /> }} />;
  if (probe.signaturesMadeAt) return <Trans ns="security-operations" i18nKey="setup.signaturesMade" components={{ date: <DateText value={probe.signaturesMadeAt} /> }} />;
  if (probe.clockSkewSeconds != null) {
    const seconds = Math.abs(probe.clockSkewSeconds);
    if (seconds === 0) return <>{t("setup.inStep")}</>;
    return t(probe.clockSkewSeconds > 0 ? "setup.ahead" : "setup.behind", { seconds: formatInlineCount(seconds) });
  }
  if (probe.freeMebibytes != null) return <>{formatFreeMebibytes(probe.freeMebibytes)}</>;
  return null;
}

function ProbeStatusText({ probe, detail }: { probe: SetupProbe; detail?: ReactNode }) {
  const { t } = useTranslation("security-operations");
  // Document storage reads Not connected while it is off, as on every page that needs it, not Skipped.
  if (connectorIds.includes(probe.id) || probe.id === "evidence_directory") {
    return <ConnectorHealthText state={connectorHealth[probe.status]} reason={detail} />;
  }
  return <StatusMark form={itemForms[probe.status]} label={t(`setup.status.${probe.status}`)} detail={detail} />;
}

function ProbeRow({ probe, isExampleWorkspace }: { probe: SetupProbe; isExampleWorkspace: boolean }) {
  const measured = probe.expiresAt != null || probe.lastBackupAt != null || probe.signaturesMadeAt != null || probe.clockSkewSeconds != null || probe.freeMebibytes != null;
  const markId = connectorMarkIds[probe.id];
  const { t } = useTranslation("security-operations");
  const name = markId && markId !== "prowler"
    ? t(probe.id.endsWith("_workspace") ? "setup.connectorWorkspace" : "setup.connection", {
      provider: providerDisplay[markId].label,
    })
    : t(`setup.probe.${probe.id}`);
  const label = <Text weight="semibold">{name}</Text>;
  const hint = formatProbeHint(probe, isExampleWorkspace);
  return (
    <ListItem
      label={markId ? <Mark kind="connector" id={markId} inline>{label}</Mark> : label}
      description={(
        <TightStack>
          <ProbeStatusText probe={probe} detail={measured ? <Measurement probe={probe} /> : undefined} />
          {hint && <Text type="supporting">{withSettingNames(hint)}</Text>}
        </TightStack>
      )}
    />
  );
}

function needsAttention(probe: SetupProbe) {
  return probe.status === "failed" || probe.status === "warning";
}

function summary(probes: readonly SetupProbe[]) {
  const working = probes.filter((probe) => probe.status === "ok").length;
  const attention = probes.filter(needsAttention).length;
  const notSetUp = probes.filter((probe) => probe.status === "skipped").length;
  const parts: string[] = [];
  if (working > 0) parts.push(translate("setup.working", { number: formatInlineCount(working) }));
  if (attention > 0) parts.push(translate("setup.needsAttention", { count: attention, number: formatInlineCount(attention) }));
  if (notSetUp > 0) parts.push(translate("setup.notSetUp", { number: formatInlineCount(notSetUp) }));
  if (parts.length === 0) return translate("setup.noItems");
  return translate("setup.summary", { items: parts.join(", ") });
}

function serverCredentialSummary(probes: readonly SetupProbe[]): string {
  // Each connector has at most one credential probe. A *_workspace probe only checks that its destination exists.
  const credentials = probes.filter((probe) => connectorIds.includes(probe.id) && !probe.id.endsWith("_workspace"));
  const working = credentials.filter((probe) => probe.status === "ok").length;
  const attention = credentials.filter(needsAttention).length;
  if (attention === 0) return working === 0 ? translate("setup.notChecked") : translate("setup.working", { number: formatInlineCount(working) });
  const attentionText = translate("setup.needsAttention", { count: attention, number: formatInlineCount(attention) });
  return working === 0 ? attentionText : translate("setup.credentialsSummary", {
    working: translate("setup.working", { number: formatInlineCount(working) }),
    attention: attentionText,
  });
}

// An item that needs attention comes before any other step, so "working" is only claimed when nothing needs it.
function NextStep({ result }: { result: SetupCheckResult }) {
  const { t } = useTranslation("security-operations");
  const attention = result.probes.filter(needsAttention);
  const expiring = attention.find((probe) => probe.id === "tls_certificate" && probe.status === "warning" && probe.expiresAt);
  const others = attention.filter((probe) => probe !== expiring);
  const fixFirst = attention.length > 0 || result.nextStep === "fix_failed_probes";
  if (!fixFirst && result.nextStep === "open_evidence") return null;
  return (
    <Region title={t("setup.nextStep")} headingId="setup-check-next-step" level={3}>
      {fixFirst && (
        <>
          {expiring?.expiresAt && (
            <Text><Trans ns="security-operations" i18nKey="setup.renew" components={{ date: <DateText value={expiring.expiresAt} /> }} /></Text>
          )}
          {(!expiring || others.length > 0) && (
            <Text>{t(expiring ? "setup.fixOthers" : "setup.fix")}</Text>
          )}
          <Text>{t("setup.rerunCheck")}</Text>
        </>
      )}
      {!fixFirst && result.nextStep === "open_github_connection" && (
        <>
          <Text>{t("setup.connectGitHub")}</Text>
          <ActionLink isFlush href={workspaceHref("github")} label={t("setup.openGitHub")} />
        </>
      )}
      {!fixFirst && result.nextStep === "enable_connector" && (
        <>
          <Text>{t("setup.enableGitHub")}</Text>
          <ActionLink isFlush href={workspaceHref("github")} label={t("setup.openGitHub")} />
        </>
      )}
    </Region>
  );
}

function Results({ result, isExampleWorkspace }: { result: SetupCheckResult; isExampleWorkspace: boolean }) {
  const { t } = useTranslation("security-operations");
  const attention = result.probes.filter(needsAttention);
  return (
    <>
      {attention.length > 0 && (
        <Region title={t("setup.attention")} level={3}>
          <Rows aria-label={t("setup.attentionItems")}>
            {attention.map((probe) => <ProbeRow key={probe.id} probe={probe} isExampleWorkspace={isExampleWorkspace} />)}
          </Rows>
        </Region>
      )}
      <NextStep result={result} />
    </>
  );
}

function partitionConnectorProbes(probes: readonly SetupProbe[]) {
  const orderedKeys: string[] = [];
  const byKey = new Map<string, SetupProbe[]>();
  for (const probe of probes) {
    const key = connectorMarkIds[probe.id] ?? probe.id;
    const group = byKey.get(key);
    if (group) group.push(probe);
    else {
      orderedKeys.push(key);
      byKey.set(key, [probe]);
    }
  }
  const active: SetupProbe[] = [];
  const unconfigured: SetupProbe[] = [];
  let unconfiguredConnectorCount = 0;
  for (const key of orderedKeys) {
    const group = byKey.get(key)!;
    if (group.every((probe) => probe.status === "skipped")) {
      unconfiguredConnectorCount += 1;
      unconfigured.push(...group);
    } else {
      active.push(...group);
    }
  }
  return { active, unconfigured, unconfiguredConnectorCount };
}

// Every item of the check, grouped, shown on demand inside the Setup check region.
function FullCheckContent({
  id,
  result,
  isExampleWorkspace,
}: {
  id: string;
  result: SetupCheckResult;
  isExampleWorkspace: boolean;
}) {
  const { t } = useTranslation("security-operations");
  const [showUnconfigured, setShowUnconfigured] = useState(false);
  return (
    <ContentStack id={id}>
      {groups.map((group) => {
        const probes = group.ids.flatMap((probeId) => result.probes.filter((probe) => probe.id === probeId));
        if (probes.length === 0) return null;
        if (group.ids === connectorIds) {
          const { active, unconfigured, unconfiguredConnectorCount } = partitionConnectorProbes(probes);
          return (
            <Region
              key={group.title}
              title={t(group.title)}
              level={3}
              actions={<ActionLink href={views.connectors.href} label={t("setup.manageConnectors")} />}
            >
              <Text color="secondary">{t("translation:setupCheck.coverage")}</Text>
              <Rows aria-label={t("setup.connectorItems")}>
                {active.map((probe) => <ProbeRow key={probe.id} probe={probe} isExampleWorkspace={isExampleWorkspace} />)}
                {unconfiguredConnectorCount > 0 && (
                  <ListItem
                    key="unconfigured-connectors"
                    label={(
                      <Text weight="semibold">
                        {t("setup.notEnabled", {
                          count: unconfiguredConnectorCount, number: formatInlineCount(unconfiguredConnectorCount),
                        })}
                      </Text>
                    )}
                    description={<ConnectorHealthText state="not_configured" />}
                    endContent={(
                      <Button
                        label={showUnconfigured ? t("setup.hideList") : t("setup.showList")}
                        variant="ghost"
                        aria-expanded={showUnconfigured}
                        onClick={() => setShowUnconfigured((open) => !open)}
                      />
                    )}
                  />
                )}
                {showUnconfigured && unconfigured.map((probe) => (
                  <ProbeRow key={probe.id} probe={probe} isExampleWorkspace={isExampleWorkspace} />
                ))}
              </Rows>
            </Region>
          );
        }
        return (
          <Region key={group.title} title={t(group.title)} level={3}>
            <Rows aria-label={t("setup.groupItems", { group: t(group.title) })}>
              {probes.map((probe) => <ProbeRow key={probe.id} probe={probe} isExampleWorkspace={isExampleWorkspace} />)}
            </Rows>
          </Region>
        );
      })}
    </ContentStack>
  );
}

export function SetupCheckAction({ state, onRerun }: { state: SetupCheckState; onRerun: () => void }) {
  const { t } = useTranslation("security-operations");
  if (state.kind === "unavailable") return null;
  return <Button label={t("setup.runAgain")} variant="secondary" isLoading={state.kind === "loading"} onClick={onRerun} />;
}

export default function SetupCheck({
  access,
  state,
  onRerun,
  leading,
  children,
}: {
  access: WorkspaceAccess;
  state: SetupCheckState;
  onRerun: () => void;
  leading?: ReactNode;
  children?: ReactNode;
}) {
  const { t } = useTranslation("security-operations");
  const { isExampleWorkspace } = useExampleIdentity(access);
  const [showFullCheck, setShowFullCheck] = useState(false);
  const fullCheckId = useId();
  const shown = state.kind === "ready" ? state.result : state.kind === "unavailable" ? undefined : state.last;
  // A failed check is the Workspace page's one banner, with every other part that failed.
  useWorkspaceRead("setupCheck", {
    failed: state.kind === "error",
    hasResult: Boolean(shown),
    loadedAt: shown?.checkedAt,
    isRetrying: state.kind === "loading",
    retry: onRerun,
  });

  if (state.kind === "unavailable") {
    return (
      <Page type="settings" actions={null} notice={<WorkspaceReadsBanner />}>
        {leading}
        <PageUnavailable />
        {children}
      </Page>
    );
  }
  if (!shown && state.kind === "error") {
    return (
      <Page type="settings" notice={<WorkspaceReadsBanner />}>
        {leading}
        <Region title={t("setup.title")}>
          <Text color="secondary">{t("setup.unavailable")}</Text>
        </Region>
        {children}
      </Page>
    );
  }
  const evidenceProbe = shown?.probes.find((probe) => probe.id === "evidence_directory" && probe.freeMebibytes != null);
  const hasConnectorProbes = Boolean(shown?.probes.some((probe) => connectorIds.includes(probe.id)));
  return (
    <Page
      type="settings"
      isBusy={state.kind === "loading"}
      notice={<WorkspaceReadsBanner />}
    >
      {leading}
      <Region
        title={t("setup.title")}
        actions={(
          <>
            <Button
              label={showFullCheck ? t("setup.hideFull") : t("setup.showFull")}
              variant="secondary"
              isDisabled={!shown}
              aria-expanded={showFullCheck}
              aria-controls={showFullCheck ? fullCheckId : undefined}
              onClick={() => setShowFullCheck((open) => !open)}
            />
            <SetupCheckAction state={state} onRerun={onRerun} />
          </>
        )}
      >
        {shown ? (
          <>
            <Facts
              placement="page"
              items={[
                { label: t("setup.testedLive"), value: <DateText value={shown.checkedAt} withTime /> },
                { label: t("translation:setupCheck.result"), value: <Text>{summary(shown.probes)}</Text> },
                ...(evidenceProbe?.freeMebibytes != null
                  ? [{ label: t("setup.storage"), value: <Text>{formatFreeMebibytes(evidenceProbe.freeMebibytes)}</Text> }]
                  : []),
                ...(hasConnectorProbes
                  ? [{
                    label: t("setup.credentials"),
                    value: (
                      <TextLink href={views.connectors.href}>
                        {serverCredentialSummary(shown.probes)}
                      </TextLink>
                    ),
                  }]
                  : []),
              ]}
            />
            <Results result={shown} isExampleWorkspace={isExampleWorkspace} />
            {showFullCheck && (
              <FullCheckContent id={fullCheckId} result={shown} isExampleWorkspace={isExampleWorkspace} />
            )}
          </>
        ) : (
          <RegionSkeleton label={t("setup.running")} rows={6} />
        )}
      </Region>
      {children}
    </Page>
  );
}
