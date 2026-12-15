import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { useWorkspaceRead, WorkspaceReadsBanner } from "../settings/workspaceReads";
import { DateText } from "../ui/DateText";
import { ContentStack, SettingCode, Facts, InlineRow, Page, PageFailure, Region, Rows, TightStack } from "../ui/layout";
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

const probeLabels: Record<ProbeId, string> = {
  oidc_discovery: "Identity provider",
  oidc_acr: "Required sign-in assurance level",
  active_operator: "Operator access",
  github_app: "GitHub connection",
  github_workspace: "GitHub connector workspace",
  google_client: "Google Workspace connection",
  google_workspace: "Google Workspace connector workspace",
  google_cloud: "Google Cloud connection",
  prowler_workspace: "Prowler import workspace",
  azure_connection: "Azure connection",
  azure_workspace: "Azure connector workspace",
  aws_account: "AWS connection",
  entra_connection: "Microsoft Entra ID connection",
  entra_workspace: "Microsoft Entra ID connector workspace",
  okta_connection: "Okta connection",
  okta_workspace: "Okta connector workspace",
  rippling_connection: "Rippling connection",
  rippling_workspace: "Rippling connector workspace",
  jumpcloud_connection: "JumpCloud connection",
  jumpcloud_workspace: "JumpCloud connector workspace",
  supabase_connection: "Supabase connection",
  supabase_workspace: "Supabase connector workspace",
  vercel_connection: "Vercel connection",
  vercel_workspace: "Vercel connector workspace",
  cloudflare_connection: "Cloudflare connection",
  cloudflare_workspace: "Cloudflare connector workspace",
  netlify_connection: "Netlify connection",
  netlify_workspace: "Netlify connector workspace",
  heroku_connection: "Heroku connection",
  heroku_workspace: "Heroku connector workspace",
  render_connection: "Render connection",
  render_workspace: "Render connector workspace",
  digitalocean_connection: "DigitalOcean connection",
  digitalocean_workspace: "DigitalOcean connector workspace",
  mongodb_atlas_connection: "MongoDB Atlas connection",
  mongodb_atlas_workspace: "MongoDB Atlas connector workspace",
  intune_connection: "Microsoft Intune connection",
  intune_workspace: "Microsoft Intune connector workspace",
  jamf_pro_connection: "Jamf Pro connection",
  jamf_pro_workspace: "Jamf Pro connector workspace",
  kandji_connection: "Kandji (Iru) connection",
  kandji_workspace: "Kandji (Iru) connector workspace",
  azure_devops_connection: "Azure DevOps connection",
  azure_devops_workspace: "Azure DevOps connector workspace",
  bitbucket_connection: "Bitbucket Cloud connection",
  bitbucket_workspace: "Bitbucket Cloud connector workspace",
  gitlab_connection: "GitLab connection",
  gitlab_workspace: "GitLab connector workspace",
  crowdstrike_falcon_connection: "CrowdStrike Falcon connection",
  crowdstrike_falcon_workspace: "CrowdStrike Falcon connector workspace",
  microsoft_defender_endpoint_connection: "Microsoft Defender for Endpoint connection",
  microsoft_defender_endpoint_workspace: "Microsoft Defender for Endpoint connector workspace",
  datadog_connection: "Datadog connection",
  datadog_workspace: "Datadog connector workspace",
  knowbe4_connection: "KnowBe4 connection",
  knowbe4_workspace: "KnowBe4 connector workspace",
  onepassword_connection: "1Password connection",
  onepassword_workspace: "1Password connector workspace",
  pagerduty_connection: "PagerDuty connection",
  pagerduty_workspace: "PagerDuty connector workspace",
  bamboohr_connection: "BambooHR connection",
  bamboohr_workspace: "BambooHR connector workspace",
  deel_connection: "Deel connection",
  deel_workspace: "Deel connector workspace",
  jira_connection: "Jira Cloud connection",
  jira_workspace: "Jira Cloud connector workspace",
  linear_connection: "Linear connection",
  linear_workspace: "Linear connector workspace",
  snyk_connection: "Snyk connection",
  snyk_workspace: "Snyk connector workspace",
  sophos_central_connection: "Sophos Central connection",
  sophos_central_workspace: "Sophos Central connector workspace",
  snowflake_connection: "Snowflake connection",
  snowflake_workspace: "Snowflake connector workspace",
  tenable_vm_connection: "Tenable VM connection",
  tenable_vm_workspace: "Tenable VM connector workspace",
  qualys_vmdr_connection: "Qualys VMDR connection",
  qualys_vmdr_workspace: "Qualys VMDR connector workspace",
  fleet_connection: "Fleet connection",
  fleet_workspace: "Fleet connector workspace",
  tls_certificate: "HTTPS certificate",
  evidence_directory: "Document storage",
  clock_skew: "Database clock",
};

const connectorIds: readonly ProbeId[] = [
  "github_app", "github_workspace", "google_client", "google_workspace", "google_cloud", "azure_connection", "azure_workspace", "aws_account",
  "entra_connection", "entra_workspace", "okta_connection", "okta_workspace", "rippling_connection", "rippling_workspace",
  "jumpcloud_connection", "jumpcloud_workspace", "supabase_connection", "supabase_workspace", "vercel_connection", "vercel_workspace",
  "cloudflare_connection", "cloudflare_workspace", "netlify_connection", "netlify_workspace",
  "heroku_connection", "heroku_workspace", "render_connection", "render_workspace", "digitalocean_connection", "digitalocean_workspace",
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
  "prowler_workspace",
];

// The connector each row is about, by the id its mark is under. An id the mark manifest does not know draws the neutral tile.
const connectorMarkIds: Partial<Record<ProbeId, string>> = {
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
  heroku_connection: "heroku",
  heroku_workspace: "heroku",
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
  fleet_workspace: "fleet",
  prowler_workspace: "prowler",
};

const groups: readonly { title: string; ids: readonly ProbeId[] }[] = [
  { title: "Sign-in", ids: ["oidc_discovery", "oidc_acr", "active_operator"] },
  { title: "Connectors", ids: connectorIds },
  { title: "Endpoint and storage", ids: ["tls_certificate", "evidence_directory", "clock_skew"] },
];

// Deployment items are not compliance checks, so a broken one reads as needing work, never as a failed check.
const itemStatus: Record<ProbeStatus, { label: string; form: "done" | "plain" | "attention" | "failure" }> = {
  ok: { label: "Working", form: "done" },
  warning: { label: "Needs attention", form: "attention" },
  failed: { label: "Not working", form: "failure" },
  skipped: { label: "Skipped", form: "plain" },
};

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
    return `${(mebibytes / (1024 * 1024)).toLocaleString("en-GB", { maximumFractionDigits: 1 })} TB free`;
  }
  if (mebibytes >= 1024) {
    return `${(mebibytes / 1024).toLocaleString("en-GB", { maximumFractionDigits: 1 })} GB free`;
  }
  return `${mebibytes.toLocaleString("en-GB")} MB free`;
}

function formatProbeHint(probe: SetupProbe, isExampleWorkspace: boolean): string | undefined {
  if (probe.id === "oidc_acr" && probe.code === "preview_sign_in") {
    return "Requires single sign-on to check.";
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
  if (isExampleWorkspace) {
    text = text.replace(/Sign-in uses preview access/g, "Sign-in uses the example roster (preview)");
  }
  text = text
    .replace(/Shared installs need OIDC sign-in\./g, "Shared workspaces require single sign-on.")
    .replace(/Shared installs\b/g, "Shared workspaces")
    .replace(/shared OIDC sign-in/g, "shared single sign-on")
    .replace(/\bOIDC sign-in\b/g, "single sign-on")
    .replace(/\bOIDC\b/g, "single sign-on");
  return text || undefined;
}

function Measurement({ probe }: { probe: SetupProbe }) {
  if (probe.expiresAt) return <>Expires <DateText value={probe.expiresAt} /></>;
  if (probe.clockSkewSeconds != null) {
    const seconds = Math.abs(probe.clockSkewSeconds);
    if (seconds === 0) return <>In step with the application server</>;
    return <>{seconds} s {probe.clockSkewSeconds > 0 ? "ahead of" : "behind"} the application server</>;
  }
  if (probe.freeMebibytes != null) return <>{formatFreeMebibytes(probe.freeMebibytes)}</>;
  return null;
}

function ProbeStatusText({ probe, detail }: { probe: SetupProbe; detail?: ReactNode }) {
  // Document storage reads Not connected while it is off, as on every page that needs it, not Skipped.
  if (connectorIds.includes(probe.id) || probe.id === "evidence_directory") {
    return <ConnectorHealthText state={connectorHealth[probe.status]} reason={detail} />;
  }
  const status = itemStatus[probe.status];
  return <StatusMark form={status.form} label={status.label} detail={detail} />;
}

function ProbeRow({ probe, isExampleWorkspace }: { probe: SetupProbe; isExampleWorkspace: boolean }) {
  const measured = probe.expiresAt != null || probe.clockSkewSeconds != null || probe.freeMebibytes != null;
  const markId = connectorMarkIds[probe.id];
  const label = <Text weight="semibold">{probeLabels[probe.id]}</Text>;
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
  if (working > 0) parts.push(`${working} working`);
  if (attention > 0) parts.push(`${attention} ${attention === 1 ? "needs" : "need"} attention`);
  if (notSetUp > 0) parts.push(`${notSetUp} not set up`);
  if (parts.length === 0) return "No items checked.";
  return `${parts.join(", ")}.`;
}

function connectorSummary(probes: readonly SetupProbe[]): string {
  const byConnector = new Map<string, ProbeStatus[]>();
  for (const probe of probes) {
    if (!connectorIds.includes(probe.id)) continue;
    const key = connectorMarkIds[probe.id] ?? probe.id;
    const statuses = byConnector.get(key);
    if (statuses) statuses.push(probe.status);
    else byConnector.set(key, [probe.status]);
  }
  let connected = 0;
  let attention = 0;
  for (const statuses of byConnector.values()) {
    if (statuses.some((status) => status === "failed" || status === "warning")) {
      attention += 1;
    } else if (statuses.some((status) => status === "ok")) {
      connected += 1;
    }
  }
  if (connected === 0 && attention === 0) return "None connected";
  if (attention === 0) return `${connected} connected`;
  const attentionText = `${attention} ${attention === 1 ? "needs" : "need"} attention`;
  return connected === 0 ? attentionText : `${connected} connected, ${attentionText}`;
}

// An item that needs attention comes before any other step, so "working" is only claimed when nothing needs it.
function NextStep({ result }: { result: SetupCheckResult }) {
  const attention = result.probes.filter(needsAttention);
  const expiring = attention.find((probe) => probe.id === "tls_certificate" && probe.status === "warning" && probe.expiresAt);
  const others = attention.filter((probe) => probe !== expiring);
  const fixFirst = attention.length > 0 || result.nextStep === "fix_failed_probes";
  if (!fixFirst && result.nextStep === "open_evidence") return null;
  return (
    <Region title="Next step" headingId="setup-check-next-step" level={3}>
      {fixFirst && (
        <>
          {expiring?.expiresAt && (
            <Text>Renew the HTTPS certificate before it expires on <DateText value={expiring.expiresAt} />.</Text>
          )}
          {(!expiring || others.length > 0) && (
            <Text>Fix the {expiring ? "other " : ""}items above that are not working or need attention.</Text>
          )}
          <Text>Then run the setup check again.</Text>
        </>
      )}
      {!fixFirst && result.nextStep === "open_github_connection" && (
        <>
          <Text>Everything this workspace needs is working. Connect GitHub and run its tests to record your first check.</Text>
          <InlineRow><Link href={workspaceHref("github")} hasUnderline>Open the GitHub connection</Link></InlineRow>
        </>
      )}
      {!fixFirst && result.nextStep === "enable_connector" && (
        <>
          <Text>GitHub is not turned on on this server yet. Its page lists the steps to turn it on. Then run the setup check again.</Text>
          <InlineRow><Link href={workspaceHref("github")} hasUnderline>Open the GitHub connection</Link></InlineRow>
        </>
      )}
    </Region>
  );
}

function Results({ result, isExampleWorkspace }: { result: SetupCheckResult; isExampleWorkspace: boolean }) {
  const attention = result.probes.filter(needsAttention);
  return (
    <>
      {attention.length > 0 && (
        <Region title="Needs attention" level={3}>
          <Rows aria-label="Items needing attention">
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
  const [showUnconfigured, setShowUnconfigured] = useState(false);
  return (
    <ContentStack id={id}>
      {groups.map((group) => {
        const probes = group.ids.flatMap((probeId) => result.probes.filter((probe) => probe.id === probeId));
        if (probes.length === 0) return null;
        if (group.title === "Connectors") {
          const { active, unconfigured, unconfiguredConnectorCount } = partitionConnectorProbes(probes);
          return (
            <Region
              key={group.title}
              title={group.title}
              level={3}
              actions={<ActionLink href={views.connectors.href} label="Manage connectors" />}
            >
              <Rows aria-label="Connectors items">
                {active.map((probe) => <ProbeRow key={probe.id} probe={probe} isExampleWorkspace={isExampleWorkspace} />)}
                {unconfiguredConnectorCount > 0 && (
                  <ListItem
                    key="unconfigured-connectors"
                    label={(
                      <Text weight="semibold">
                        {unconfiguredConnectorCount === 1
                          ? "1 connector not enabled"
                          : `${unconfiguredConnectorCount} connectors not enabled`}
                      </Text>
                    )}
                    description={<ConnectorHealthText state="not_configured" />}
                    endContent={(
                      <Button
                        label={showUnconfigured ? "Hide list" : "Show list"}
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
          <Region key={group.title} title={group.title} level={3}>
            <Rows aria-label={`${group.title} items`}>
              {probes.map((probe) => <ProbeRow key={probe.id} probe={probe} isExampleWorkspace={isExampleWorkspace} />)}
            </Rows>
          </Region>
        );
      })}
    </ContentStack>
  );
}

export function SetupCheckAction({ state, onRerun }: { state: SetupCheckState; onRerun: () => void }) {
  if (state.kind === "unavailable") return null;
  return <Button label="Run again" variant="secondary" isLoading={state.kind === "loading"} onClick={onRerun} />;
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
  const { isExampleWorkspace } = useExampleIdentity(access);
  const [showFullCheck, setShowFullCheck] = useState(false);
  const fullCheckId = useId();
  const shown = state.kind === "ready" ? state.result : state.kind === "unavailable" ? undefined : state.last;
  const coordinated = useWorkspaceRead("setupCheck", {
    failed: state.kind === "error",
    hasResult: Boolean(shown),
    loadedAt: shown?.checkedAt,
    isRetrying: state.kind === "loading",
    retry: onRerun,
  });

  if (state.kind === "unavailable") {
    return (
      <Page type="settings" actions={null} notice={coordinated ? <WorkspaceReadsBanner /> : undefined}>
        {leading}
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Setup check unavailable"
        />
        {children}
      </Page>
    );
  }
  if (!shown && state.kind === "error") {
    if (coordinated) {
      return (
        <Page type="settings" notice={<WorkspaceReadsBanner />}>
          {leading}
          <Region title="Setup check">
            <Text color="secondary">Not available</Text>
          </Region>
          {children}
        </Page>
      );
    }
    return (
      <Page type="settings">
        {leading}
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not run the setup check"
          onRetry={onRerun}
        />
        {children}
      </Page>
    );
  }
  const fallbackNotice = shown && state.kind === "error" ? (
    <PageFailure
      kind="refresh"
      title="The setup check could not be refreshed"
      loadedAt={shown.checkedAt}
      onRetry={onRerun}
    />
  ) : undefined;
  const evidenceProbe = shown?.probes.find((probe) => probe.id === "evidence_directory" && probe.freeMebibytes != null);
  const hasConnectorProbes = Boolean(shown?.probes.some((probe) => connectorIds.includes(probe.id)));
  return (
    <Page
      type="settings"
      isBusy={state.kind === "loading"}
      notice={coordinated ? <WorkspaceReadsBanner /> : fallbackNotice}
    >
      {leading}
      <Region
        title="Setup check"
        actions={(
          <>
            <Button
              label={showFullCheck ? "Hide full check" : "Show full check"}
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
                { label: "Tested live", value: <DateText value={shown.checkedAt} withTime /> },
                { label: "Result", value: <Text>{summary(shown.probes)}</Text> },
                ...(evidenceProbe?.freeMebibytes != null
                  ? [{ label: "Storage", value: <Text>{formatFreeMebibytes(evidenceProbe.freeMebibytes)}</Text> }]
                  : []),
                ...(hasConnectorProbes
                  ? [{
                    label: "Connectors",
                    value: (
                      <Link href={views.connectors.href} hasUnderline>
                        {connectorSummary(shown.probes)}
                      </Link>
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
          <RegionSkeleton label="Running the setup check" rows={6} />
        )}
      </Region>
      {children}
    </Page>
  );
}
