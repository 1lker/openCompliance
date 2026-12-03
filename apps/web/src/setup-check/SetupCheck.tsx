import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { StatusDot, type StatusDotVariant } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, type ComponentProps, type ReactNode } from "react";
import { DateText } from "../ui/DateText";
import "../ui/icons";
import type { OcIconName } from "../ui/icons";
import { views } from "../workspace-nav";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { ProbeId, ProbeStatus, SetupCheckResult, SetupProbe } from "./transport";
import type { SetupCheckState } from "./useSetupCheck";
import "./setup-check.css";

const probeLabels: Record<ProbeId, string> = {
  oidc_discovery: "Identity provider",
  oidc_acr: "Required sign-in assurance level",
  active_operator: "Operator access",
  github_app: "GitHub App",
  github_workspace: "GitHub connector workspace",
  google_client: "Google OAuth client",
  google_workspace: "Google Workspace connector workspace",
  prowler_workspace: "Prowler import workspace",
  tls_certificate: "HTTPS certificate",
  evidence_directory: "Evidence storage",
  clock_skew: "Database clock",
};

const connectorIds: readonly ProbeId[] = ["github_app", "github_workspace", "google_client", "google_workspace", "prowler_workspace"];

const groups: readonly { title: string; ids: readonly ProbeId[] }[] = [
  { title: "Sign-in", ids: ["oidc_discovery", "oidc_acr", "active_operator"] },
  { title: "Connectors", ids: connectorIds },
  { title: "Endpoint and storage", ids: ["tls_certificate", "evidence_directory", "clock_skew"] },
];

// Deployment items are not compliance checks, so a broken one reads as needing work, never as a failed check.
const itemStatus: Record<ProbeStatus, { label: string; icon: IconName; color: ComponentProps<typeof Icon>["color"] }> = {
  ok: { label: "Working", icon: "check", color: "inherit" },
  warning: { label: "Needs attention", icon: "warning", color: "warning" },
  failed: { label: "Not working", icon: "error", color: "warning" },
  skipped: { label: "Skipped", icon: "info", color: "secondary" },
};

// Connector rows use the connector health family: tone and icon differ per state, never the words alone.
const connectorHealth: Record<ProbeStatus, { label: string; icon: OcIconName | IconName; variant: StatusDotVariant }> = {
  ok: { label: "Connected", icon: "oc:connected", variant: "neutral" },
  warning: { label: "Needs attention", icon: "oc:needsAttention", variant: "warning" },
  failed: { label: "Needs attention", icon: "oc:needsAttention", variant: "warning" },
  skipped: { label: "Not connected", icon: "oc:notConnected", variant: "neutral" },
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

function ProbeStatusText({ probe }: { probe: SetupProbe }) {
  if (connectorIds.includes(probe.id)) {
    const health = connectorHealth[probe.status];
    return (
      <>
        <StatusDot
          className="setup-check-health-dot"
          variant={health.variant}
          label={health.label}
          icon={<Icon icon={health.icon} size="xsm" />}
        />
        <Text weight="medium" aria-hidden="true">{health.label}</Text>
      </>
    );
  }
  const status = itemStatus[probe.status];
  return (
    <>
      <Icon icon={status.icon} size="sm" color={status.color} />
      <Text weight="medium">{status.label}</Text>
    </>
  );
}

function ProbeRow({ probe }: { probe: SetupProbe }) {
  const measured = probe.expiresAt != null || probe.clockSkewSeconds != null || probe.freeMebibytes != null;
  return (
    <ListItem
      label={<Text weight="semibold">{probeLabels[probe.id]}</Text>}
      description={(
        <VStack gap={1} className="setup-check-detail">
          <HStack gap={1.5} wrap="wrap" vAlign="center">
            <ProbeStatusText probe={probe} />
            {measured && <Text type="supporting"><Measurement probe={probe} /></Text>}
          </HStack>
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
    <VStack as="section" gap={2} aria-labelledby="setup-check-next-step">
      <Heading level={2} id="setup-check-next-step">Next step</Heading>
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
          <HStack><Link href="/?view=github" hasUnderline>Open the GitHub connection</Link></HStack>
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
    </VStack>
  );
}

function Results({ result }: { result: SetupCheckResult }) {
  return (
    <>
      <VStack gap={1}>
        <Text type="supporting">
          Sign-in, connectors, the HTTPS endpoint and evidence storage, tested live from this server at <DateText value={result.checkedAt} withTime />.
        </Text>
        <Text>{summary(result.probes)}</Text>
        <HStack><Button label="Manage connectors" variant="secondary" href={views.connectors.href} /></HStack>
      </VStack>
      {groups.map((group) => {
        const probes = group.ids.flatMap((id) => result.probes.filter((probe) => probe.id === id));
        if (probes.length === 0) return null;
        return (
          <VStack as="section" key={group.title} gap={2} aria-label={group.title}>
            <Heading level={2}>{group.title}</Heading>
            <List aria-label={`${group.title} items`} hasDividers>
              {probes.map((probe) => <ProbeRow key={probe.id} probe={probe} />)}
            </List>
          </VStack>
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
