import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { StatusDot, type StatusDotVariant } from "@astryxdesign/core/StatusDot";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment } from "react";
import { DateText } from "../ui/DateText";
import type { OcIconName } from "../ui/icons";
import "../ui/icons";
import { DisconnectedBy } from "./CollectionNotice";
import {
  providerLabels, resourceLabels, type Connector, type ConnectorHealth, type SecretProblem,
} from "./transport";

export type ConnectorAction = "validate" | "scope" | "rotate" | "disconnect" | "reconnect";

type HealthForm = { label: string; detail?: string; variant: StatusDotVariant; icon: IconName | OcIconName };

/** Connection health is its own fact (pattern 7): a labelled StatusDot, never merged with coverage or results. */
const healthForms: Record<ConnectorHealth, HealthForm> = {
  unchecked: { label: "Connected", detail: "Not checked yet", variant: "neutral", icon: "oc:connected" },
  healthy: { label: "Connected", variant: "neutral", icon: "oc:connected" },
  degraded: { label: "Needs attention", detail: "Degraded: rate limited or partial", variant: "warning", icon: "oc:needsAttention" },
  failing: { label: "Needs attention", detail: "Failing: access refused or unreachable", variant: "warning", icon: "warning" },
  disconnected: { label: "Not connected", detail: "Disconnected", variant: "neutral", icon: "oc:notConnected" },
};

const secretProblemTexts: Record<SecretProblem, string> = {
  unreadable: "The secret file cannot be read.",
  refused: "The secret reference is not a regular file inside the secret directory.",
  invalid_key: "The secret file holds no valid private key.",
};

export function HealthText({ health }: { health: ConnectorHealth }) {
  const form = healthForms[health];
  return (
    <VStack gap={0.5}>
      <HStack as="span" gap={1.5} vAlign="center">
        <StatusDot variant={form.variant} label={form.label} icon={<Icon icon={form.icon} size="xsm" />} />
        <Text>{form.label}</Text>
      </HStack>
      {form.detail && <Text type="supporting">{form.detail}</Text>}
    </VStack>
  );
}

function RunTime({ label, value, empty }: { label: string; value: string | null; empty: string }) {
  return (
    <Text type="supporting">{label}: {value ? <DateText value={value} withTime /> : empty}</Text>
  );
}

function RunTimes({ connector }: { connector: Connector }) {
  return (
    <VStack gap={0.5}>
      <RunTime label="Last complete run" value={connector.lastCompleteRunAt} empty="none yet" />
      <RunTime label="Last attempt" value={connector.lastAttemptAt} empty="none yet" />
      <RunTime label="Next run" value={connector.nextRunAt}
        empty={connector.collection === "disconnected" ? "stopped" : "not scheduled"} />
    </VStack>
  );
}

function GitHubRepositories({ connector }: { connector: Connector }) {
  const { collectedResource } = connector;
  const collected = (resource: string) =>
    collectedResource?.selected === true && collectedResource.resource.toLowerCase() === resource.toLowerCase();
  return (
    <VStack gap={3}>
      <VStack gap={3} as="ul">
        {connector.resources.map((resource) => (
          <li key={resource}>
            <Text>
              <Code size="inherit">{resource}</Code>
              {collectedResource && <> <Text type="supporting">{collected(resource) ? "Collected" : "Validated only"}</Text></>}
            </Text>
          </li>
        ))}
      </VStack>
      {collectedResource?.selected === false && (
        <Text type="supporting">
          <Code size="inherit">{collectedResource.resource}</Code> is the configured
          repository and is not selected, so no run is scheduled.
        </Text>
      )}
    </VStack>
  );
}

/** Google Workspace keeps immutable Directory IDs only, so the row counts them instead of printing them. */
function GoogleSelection({ connector }: { connector: Connector }) {
  const users = Math.max(connector.resources.length - 1, 0);
  return (
    <VStack gap={0.5}>
      {connector.resources.length > 0 && <Text>Customer account</Text>}
      <Text>{users === 0 ? "No users selected" : users === 1 ? "1 selected user" : `${users} selected users`}</Text>
    </VStack>
  );
}

function ConnectorIdentity({ connector, isNarrow }: { connector: Connector; isNarrow: boolean }) {
  return (
    <VStack gap={0.5}>
      <Text weight="semibold">{providerLabels[connector.provider]}</Text>
      <Text type="supporting">{resourceLabels[connector.provider]}</Text>
      {connector.provider === "github" ? <GitHubRepositories connector={connector} /> : <GoogleSelection connector={connector} />}
      {isNarrow && (
        <VStack gap={1}>
          <HealthCell connector={connector} />
          <RunTimes connector={connector} />
          <SecretCell connector={connector} />
        </VStack>
      )}
    </VStack>
  );
}

function HealthCell({ connector }: { connector: Connector }) {
  return (
    <VStack gap={0.5}>
      <HealthText health={connector.health} />
      {connector.disconnected && <Text type="supporting"><DisconnectedBy connector={connector} /></Text>}
      {connector.secretProblem && <Text type="supporting">{secretProblemTexts[connector.secretProblem]}</Text>}
      {connector.lastRunCoverage === "incomplete" && <Text type="supporting">Last run incomplete</Text>}
    </VStack>
  );
}

/** The file name stays whole, and wraps after its separators; only the directory in front of it is shortened. */
function shortenReference(reference: string) {
  const slash = reference.lastIndexOf("/");
  const parts = reference.slice(slash + 1).split(/(?<=[_.-])/);
  return (
    <>
      {slash === -1 ? null : "…/"}
      {parts.map((part, index) => <Fragment key={index}>{index > 0 && <wbr />}{part}</Fragment>)}
    </>
  );
}

function SecretCell({ connector }: { connector: Connector }) {
  const { secretReference, previousSecretReference } = connector;
  return (
    <VStack gap={0.5}>
      {secretReference.source === "setting" ? (
        <Text>Setting <Code size="inherit">{secretReference.reference}</Code></Text>
      ) : (
        <Tooltip content={secretReference.reference}>
          <Text><Code size="inherit">{shortenReference(secretReference.reference)}</Code></Text>
        </Tooltip>
      )}
      {previousSecretReference && (
        <Text type="supporting">Previous reference kept until the next complete run</Text>
      )}
    </VStack>
  );
}

function actionsFor(connector: Connector, onAction: (action: ConnectorAction) => void) {
  const disconnected = connector.collection === "disconnected";
  return [
    ...(connector.actions.validate ? [{ label: "Validate", onClick: () => onAction("validate") }] : []),
    ...(connector.actions.changeScope ? [{ label: "Change scope", onClick: () => onAction("scope") }] : []),
    ...(connector.actions.rotateSecret ? [{ label: "Rotate secret", onClick: () => onAction("rotate") }] : []),
    ...(disconnected
      ? [{ label: "Reconnect", onClick: () => onAction("reconnect") }]
      : [
        ...(connector.actions.validate || connector.actions.changeScope || connector.actions.rotateSecret
          ? [{ type: "divider" as const }] : []),
        { label: "Disconnect", variant: "destructive" as const, onClick: () => onAction("disconnect") },
      ]),
  ];
}

export default function ConnectorTable({ connectors, isNarrow, onAction }: {
  connectors: Connector[];
  isNarrow: boolean;
  onAction: (connector: Connector, action: ConnectorAction) => void;
}) {
  const identity: TableColumn<Connector> = {
    key: "connector",
    header: "Connector",
    width: proportional(1, { minWidth: isNarrow ? 0 : 200 }),
    renderCell: (connector) => <ConnectorIdentity connector={connector} isNarrow={isNarrow} />,
  };
  const actions: TableColumn<Connector> = {
    key: "actions",
    header: "Actions",
    width: pixel(72),
    renderCell: (connector) => (
      <MoreMenu
        label={`Actions for ${providerLabels[connector.provider]}`}
        size="lg"
        alignment="end"
        items={actionsFor(connector, (action) => onAction(connector, action))}
      />
    ),
  };
  const columns: TableColumn<Connector>[] = isNarrow ? [identity, actions] : [
    identity,
    { key: "health", header: "Health", width: pixel(200), renderCell: (connector) => <HealthCell connector={connector} /> },
    { key: "runs", header: "Runs", width: pixel(280), renderCell: (connector) => <RunTimes connector={connector} /> },
    {
      key: "secret",
      header: "Secret reference",
      width: proportional(1, { minWidth: 200 }),
      renderCell: (connector) => <SecretCell connector={connector} />,
    },
    actions,
  ];
  return (
    <VStack isScrollable maxWidth="100%">
      <Table aria-label="Connectors" data={connectors} idKey="provider" density="compact" verticalAlign="top"
        columns={columns} />
    </VStack>
  );
}
