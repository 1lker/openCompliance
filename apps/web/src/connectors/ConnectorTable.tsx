import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { StatusDot, type StatusDotVariant } from "@astryxdesign/core/StatusDot";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import type { OcIconName } from "../ui/icons";
import "../ui/icons";
import { providerLabels, resourceLabels, type Connector, type ConnectorHealth } from "./transport";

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

function When({ value, empty }: { value: string | null; empty: string }) {
  return value ? <Text><DateText value={value} withTime /></Text> : <Text type="supporting">{empty}</Text>;
}

function ConnectorIdentity({ connector, isNarrow }: { connector: Connector; isNarrow: boolean }) {
  return (
    <VStack gap={0.5} style={{ minWidth: 0 }}>
      <Text weight="semibold">{providerLabels[connector.provider]}</Text>
      <Text type="supporting">{resourceLabels[connector.provider]}</Text>
      <VStack gap={0.5} as="ul" className="connectors-resources">
        {connector.resources.map((resource) => (
          <li key={resource}><Text><Code size="inherit" className="connectors-resource">{resource}</Code></Text></li>
        ))}
      </VStack>
      {isNarrow && (
        <VStack gap={1}>
          <HealthCell connector={connector} />
          <Text type="supporting">Last complete run: {connector.lastCompleteRunAt
            ? <DateText value={connector.lastCompleteRunAt} withTime /> : "none yet"}</Text>
          <Text type="supporting">Next run: {connector.nextRunAt
            ? <DateText value={connector.nextRunAt} withTime />
            : connector.collection === "disconnected" ? "stopped" : "not scheduled"}</Text>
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
      {connector.disconnected && (
        <Text type="supporting">
          By {connector.disconnected.by.displayName || "a former member"}, <DateText value={connector.disconnected.at} withTime />
        </Text>
      )}
      {connector.lastRunCoverage === "incomplete" && <Text type="supporting">Last run incomplete</Text>}
    </VStack>
  );
}

function SecretCell({ connector }: { connector: Connector }) {
  const { secretReference, previousSecretReference } = connector;
  return (
    <VStack gap={0.5} style={{ minWidth: 0 }}>
      {secretReference.source === "setting" ? (
        <Text>Setting <Code size="inherit" className="connectors-resource">{secretReference.reference}</Code></Text>
      ) : (
        <Identifier value={secretReference.reference} label="secret reference" />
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
    width: proportional(2, { minWidth: isNarrow ? 0 : 200 }),
    renderCell: (connector) => <ConnectorIdentity connector={connector} isNarrow={isNarrow} />,
  };
  const actions: TableColumn<Connector> = {
    key: "actions",
    header: "Actions",
    width: pixel(72),
    renderCell: (connector) => (
      <MoreMenu
        data-connector-actions={connector.provider}
        label={`Actions for ${providerLabels[connector.provider]}`}
        size="lg"
        alignment="end"
        items={actionsFor(connector, (action) => onAction(connector, action))}
      />
    ),
  };
  const columns: TableColumn<Connector>[] = isNarrow ? [identity, actions] : [
    identity,
    { key: "health", header: "Health", width: pixel(180), renderCell: (connector) => <HealthCell connector={connector} /> },
    {
      key: "lastComplete",
      header: "Last complete run",
      width: pixel(170),
      renderCell: (connector) => <When value={connector.lastCompleteRunAt} empty="None yet" />,
    },
    {
      key: "lastAttempt",
      header: "Last attempt",
      width: pixel(170),
      renderCell: (connector) => <When value={connector.lastAttemptAt} empty="None yet" />,
    },
    {
      key: "nextRun",
      header: "Next run",
      width: pixel(170),
      renderCell: (connector) => <When value={connector.nextRunAt}
        empty={connector.collection === "disconnected" ? "Stopped" : "Not scheduled"} />,
    },
    {
      key: "secret",
      header: "Secret reference",
      width: proportional(1, { minWidth: 180 }),
      renderCell: (connector) => <SecretCell connector={connector} />,
    },
    actions,
  ];
  return (
    <VStack className="connectors-table-frame">
      <Table aria-label="Connectors" data={connectors} idKey="provider" density="compact" verticalAlign="top"
        columns={columns} />
    </VStack>
  );
}
