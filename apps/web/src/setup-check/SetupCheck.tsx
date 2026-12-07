import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, type ReactNode } from "react";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import { Region } from "../ui/Region";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { StatusMark } from "../ui/status/StatusMark";
import "../ui/icons";
import { views } from "../workspace-nav";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { ProbeId, ProbeStatus, SetupCheckResult, SetupProbe } from "./transport";
import type { SetupCheckState } from "./useSetupCheck";
import "./setup-check.css";
import { workspaceHref } from "../routes/paths";

const probeLabels: Record<ProbeId, string> = {
  oidc_discovery: "Identity provider",
  oidc_acr: "Required sign-in assurance level",
  active_operator: "Operator access",
  github_app: "GitHub App",
  github_workspace: "GitHub connector workspace",
  google_client: "Google OAuth client",
  google_workspace: "Google Workspace connector workspace",
  google_cloud: "Google Cloud service account",
  prowler_workspace: "Prowler import workspace",
  azure_connection: "Azure connection",
  azure_workspace: "Azure connector workspace",
  aws_account: "AWS account",
  entra_connection: "Microsoft Entra ID connection",
  entra_workspace: "Microsoft Entra ID connector workspace",
  okta_connection: "Okta connection",
  okta_workspace: "Okta connector workspace",
  rippling_connection: "Rippling connection",
  rippling_workspace: "Rippling connector workspace",
  tls_certificate: "HTTPS certificate",
  evidence_directory: "Evidence storage",
  clock_skew: "Database clock",
};

const connectorIds: readonly ProbeId[] = [
  "github_app", "github_workspace", "google_client", "google_workspace", "google_cloud", "azure_connection", "azure_workspace", "aws_account",
  "entra_connection", "entra_workspace", "okta_connection", "okta_workspace", "rippling_connection", "rippling_workspace", "prowler_workspace",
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
  prowler_workspace: "prowler",
};

const groups: readonly { title: string; ids: readonly ProbeId[] }[] = [
  { title: "Sign-in", ids: ["oidc_discovery", "oidc_acr", "active_operator"] },
  { title: "Connectors", ids: connectorIds },
  { title: "Endpoint and storage", ids: ["tls_certificate", "evidence_directory", "clock_skew"] },
];

// Deployment items are not compliance checks, so a broken one reads as needing work, never as a failed check.
const itemStatus: Record<ProbeStatus, { label: string; form: "on" | "plain" | "attention" | "failure" }> = {
  ok: { label: "Working", form: "on" },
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

// A setting name is code that moves to the next line as a whole. Only a name wider than the screen breaks, and then at an underscore.
function withSettingNames(text: string): ReactNode[] {
  return text.split(settingName).map((part, index) => (index % 2 === 0
    ? part
    : (
      <Code key={index} className="setup-check-setting">
        <bdi>
          {part.split("_").map((word, position) => (
            <Fragment key={position}>{position > 0 && <>_<wbr /></>}{word}</Fragment>
          ))}
        </bdi>
      </Code>
    )));
}

function Measurement({ probe }: { probe: SetupProbe }) {
  if (probe.expiresAt) return <>Expires <DateText value={probe.expiresAt} /></>;
  if (probe.clockSkewSeconds != null) {
    const seconds = Math.abs(probe.clockSkewSeconds);
    if (seconds === 0) return <>In step with the application server</>;
    return <>{seconds} s {probe.clockSkewSeconds > 0 ? "ahead of" : "behind"} the application server</>;
  }
  if (probe.freeMebibytes != null) return <>{probe.freeMebibytes.toLocaleString("en-GB")} MiB free</>;
  return null;
}

function ProbeStatusText({ probe, detail }: { probe: SetupProbe; detail?: ReactNode }) {
  if (connectorIds.includes(probe.id)) {
    return <ConnectorHealthText state={connectorHealth[probe.status]} reason={detail} />;
  }
  const status = itemStatus[probe.status];
  return <StatusMark form={status.form} label={status.label} detail={detail} />;
}

function ProbeRow({ probe }: { probe: SetupProbe }) {
  const measured = probe.expiresAt != null || probe.clockSkewSeconds != null || probe.freeMebibytes != null;
  const markId = connectorMarkIds[probe.id];
  const label = <Text weight="semibold">{probeLabels[probe.id]}</Text>;
  return (
    <ListItem
      label={markId ? <Mark kind="connector" id={markId} inline>{label}</Mark> : label}
      description={(
        <VStack gap={1} className="setup-check-detail">
          <ProbeStatusText probe={probe} detail={measured ? <Measurement probe={probe} /> : undefined} />
          {probe.hint && <Text type="supporting">{withSettingNames(probe.hint)}</Text>}
        </VStack>
      )}
    />
  );
}

function needsAttention(probe: SetupProbe) {
  return probe.status === "failed" || probe.status === "warning";
}

function summary(probes: readonly SetupProbe[]) {
  const attention = probes.filter(needsAttention).length;
  const tested = `${probes.length} ${probes.length === 1 ? "item" : "items"} tested`;
  if (attention === 0) return `${tested}, none need attention.`;
  return `${tested}, ${attention} ${attention === 1 ? "needs" : "need"} attention.`;
}

// An item that needs attention comes before any other step, so "working" is only claimed when nothing needs it.
function NextStep({ result }: { result: SetupCheckResult }) {
  const attention = result.probes.filter(needsAttention);
  const expiring = attention.find((probe) => probe.id === "tls_certificate" && probe.status === "warning" && probe.expiresAt);
  const others = attention.filter((probe) => probe !== expiring);
  const fixFirst = attention.length > 0 || result.nextStep === "fix_failed_probes";
  return (
    <Region title="Next step" headingId="setup-check-next-step">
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
          <Text>Everything this workspace needs is working. Capture a pull request to record your first check.</Text>
          <HStack><Link href={workspaceHref("github")} hasUnderline>Open the GitHub connection</Link></HStack>
        </>
      )}
      {!fixFirst && result.nextStep === "enable_connector" && (
        <Text>Set up the GitHub connector for this workspace on the server that runs Open Compliance, restart the server, then run the setup check again. After that, capture a pull request to record your first check.</Text>
      )}
      {!fixFirst && result.nextStep === "open_evidence" && (
        <>
          <Text>This workspace already has recorded checks.</Text>
          <HStack><Link href={views.evidence.href} hasUnderline>Open evidence</Link></HStack>
        </>
      )}
    </Region>
  );
}

function Results({ result }: { result: SetupCheckResult }) {
  return (
    <>
      <ConnectionFacts>
        <MetadataListItem label="Tested live">
          <DateText value={result.checkedAt} withTime />
        </MetadataListItem>
        <MetadataListItem label="Result">
          <Text>{summary(result.probes)}</Text>
        </MetadataListItem>
      </ConnectionFacts>
      {groups.map((group) => {
        const probes = group.ids.flatMap((id) => result.probes.filter((probe) => probe.id === id));
        if (probes.length === 0) return null;
        return (
          <Region
            key={group.title}
            title={group.title}
            actions={group.title === "Connectors"
              ? <Link href={views.connectors.href} hasUnderline>Manage connectors</Link>
              : undefined}
          >
            <List aria-label={`${group.title} items`} hasDividers edge="flush">
              {probes.map((probe) => <ProbeRow key={probe.id} probe={probe} />)}
            </List>
          </Region>
        );
      })}
      <NextStep result={result} />
    </>
  );
}

export function SetupCheckAction({ state, onRerun }: { state: SetupCheckState; onRerun: () => void }) {
  return <Button label="Run again" variant="primary" isLoading={state.kind === "loading"} onClick={onRerun} />;
}

export default function SetupCheck({ state, onRerun }: { state: SetupCheckState; onRerun: () => void }) {
  if (state.kind === "unavailable") {
    return (
      <EmptyState
        title="Setup check unavailable"
        description="Only operators of a private workspace can run the setup check."
        headingLevel={2}
      />
    );
  }
  const shown = state.kind === "ready" ? state.result : state.last;
  if (!shown) {
    return state.kind === "error"
      ? <Banner status="error" role="alert" title="Could not run the setup check" endContent={<Button label="Retry" onClick={onRerun} />} />
      : <WorkspacePending view="setup-check" />;
  }
  return (
    <VStack as="section" gap={5} aria-label="Setup check results" aria-busy={state.kind === "loading"}>
      {state.kind === "error" && (
        <Banner
          status="warning"
          role="status"
          title="The setup check could not be refreshed"
          description={<>Showing the result from <DateText value={shown.checkedAt} withTime />.</>}
          endContent={<Button label="Retry" onClick={onRerun} />}
        />
      )}
      <Results result={shown} />
    </VStack>
  );
}
