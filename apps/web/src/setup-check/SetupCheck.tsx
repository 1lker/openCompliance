import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, type ComponentProps, type ReactNode } from "react";
import { views } from "../workspace-nav";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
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

const groups: readonly { title: string; ids: readonly ProbeId[] }[] = [
  { title: "Sign-in", ids: ["oidc_discovery", "oidc_acr", "active_operator"] },
  {
    title: "Connectors",
    ids: ["github_app", "github_workspace", "google_client", "google_workspace", "prowler_workspace"],
  },
  { title: "Endpoint and storage", ids: ["tls_certificate", "evidence_directory", "clock_skew"] },
];

const statusSpecs: Record<ProbeStatus, { label: string; icon: IconName; color: ComponentProps<typeof Icon>["color"] }> = {
  ok: { label: "Working", icon: "check", color: "inherit" },
  warning: { label: "Needs attention", icon: "warning", color: "warning" },
  failed: { label: "Failed", icon: "error", color: "error" },
  skipped: { label: "Skipped", icon: "info", color: "secondary" },
};

const settingName = /([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)/;

// A long setting name wraps at its underscores on narrow screens instead of in the middle of a word.
function breakable(text: string): ReactNode[] {
  return text.split(settingName).map((part, index) => (index % 2 === 0
    ? part
    : (
      <Fragment key={index}>
        {part.split("_").map((word, position) => (
          <Fragment key={position}>{position > 0 && <>_<wbr /></>}{word}</Fragment>
        ))}
      </Fragment>
    )));
}

function Measurement({ probe }: { probe: SetupProbe }) {
  if (probe.expiresAt) return <>Expires <CheckTimestamp value={probe.expiresAt} compact /></>;
  if (probe.clockSkewSeconds != null) {
    const seconds = Math.abs(probe.clockSkewSeconds);
    if (seconds === 0) return <>In step with the application server</>;
    return <>{seconds} s {probe.clockSkewSeconds > 0 ? "ahead of" : "behind"} the application server</>;
  }
  if (probe.freeMebibytes != null) return <>{probe.freeMebibytes.toLocaleString("en-GB")} MiB free</>;
  return null;
}

function ProbeRow({ probe }: { probe: SetupProbe }) {
  const spec = statusSpecs[probe.status];
  const measured = probe.expiresAt != null || probe.clockSkewSeconds != null || probe.freeMebibytes != null;
  return (
    <ListItem
      label={<Text weight="semibold">{probeLabels[probe.id]}</Text>}
      description={(
        <VStack gap={1} className="setup-check-detail">
          <HStack gap={1.5} wrap="wrap" vAlign="center">
            <Icon icon={spec.icon} size="sm" color={spec.color} />
            <Text weight="medium">{spec.label}</Text>
            {measured && <Text type="supporting"><Measurement probe={probe} /></Text>}
          </HStack>
          {probe.hint && <Text type="supporting">{breakable(probe.hint)}</Text>}
        </VStack>
      )}
    />
  );
}

function summary(probes: readonly SetupProbe[]) {
  const count = (status: ProbeStatus) => probes.filter((probe) => probe.status === status).length;
  return `${probes.length} checks run: ${count("ok")} working, ${count("warning")} need attention, ${count("failed")} failed, ${count("skipped")} skipped.`;
}

function NextStep({ result }: { result: SetupCheckResult }) {
  return (
    <VStack as="section" gap={2} aria-labelledby="setup-check-next-step">
      <Heading level={2} id="setup-check-next-step">Next step</Heading>
      {result.nextStep === "fix_failed_probes" && (
        <Text>Fix the failed checks above, then run the setup check again.</Text>
      )}
      {result.nextStep === "open_github_connection" && (
        <>
          <Text>Everything this workspace needs is working. Capture a pull request to record your first check.</Text>
          <HStack><Link href="/?view=github" hasUnderline>Open the GitHub connection</Link></HStack>
        </>
      )}
      {result.nextStep === "enable_connector" && (
        <Text>Enable the GitHub connector for this workspace (see docs/connector-setup.md), then run the setup check again to record your first check.</Text>
      )}
      {result.nextStep === "open_evidence" && (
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
          Sign-in, connectors, the HTTPS endpoint and evidence storage, checked live from this server at <CheckTimestamp value={result.checkedAt} compact />.
        </Text>
        <Text>{summary(result.probes)}</Text>
      </VStack>
      {groups.map((group) => {
        const probes = group.ids.flatMap((id) => result.probes.filter((probe) => probe.id === id));
        if (probes.length === 0) return null;
        return (
          <VStack as="section" key={group.title} gap={2} aria-label={group.title}>
            <Heading level={2}>{group.title}</Heading>
            <List aria-label={`${group.title} checks`} hasDividers>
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
          description={<>Showing the result from <CheckTimestamp value={shown.checkedAt} compact />.</>}
          endContent={<Button label="Retry" onClick={onRerun} />}
        />
      )}
      <Results result={shown} />
    </VStack>
  );
}
