import { Code } from "@astryxdesign/core/Code";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment } from "react";
import { DateText } from "../ui/DateText";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { DisconnectedBy } from "./CollectionNotice";
import { Mark } from "../ui/marks/Mark";
import { providerDisplay } from "./providerDisplay";
import {
  type Connector, type ConnectorHealth, type SecretProblem,
} from "./transport";

export type ConnectorAction = "validate" | "scope" | "rotate" | "disconnect" | "reconnect";

/**
 * The inventory's health, drawn as connection health: the kit decides the form, and the
 * inventory keeps what it knows about the state as a supporting line.
 */
const inventoryHealth: Record<ConnectorHealth, { state: ConnectionHealthState; detail?: string }> = {
  unchecked: { state: "configured", detail: "Not checked yet" },
  healthy: { state: "verified" },
  degraded: { state: "degraded", detail: "Degraded: rate limited or partial" },
  failing: { state: "failing", detail: "Failing: access refused or unreachable" },
  disconnected: { state: "not_configured", detail: "Disconnected" },
};

const secretProblemTexts: Record<SecretProblem, string> = {
  unreadable: "The secret file cannot be read.",
  refused: "The secret reference is not a regular file inside the secret directory.",
  invalid_key: "The secret file holds no valid private key.",
};

export function HealthText({ health }: { health: ConnectorHealth }) {
  const { state, detail } = inventoryHealth[health];
  return (
    <VStack gap={0.5}>
      <ConnectorHealthText state={state} />
      {detail && <Text type="supporting">{detail}</Text>}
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

/** Google Workspace reads one customer account; its administrator roster is confirmed on the connector's own screen. */
function GoogleSelection({ connector }: { connector: Connector }) {
  return (
    <VStack gap={0.5}>
      {connector.resources.length > 0 && <Text>Customer account</Text>}
      <Text type="supporting" color="secondary">Administrator roster on the Google Workspace screen</Text>
    </VStack>
  );
}

/** Azure subscriptions are counted here; the Azure connection screen names each one. */
function AzureSubscriptions({ connector }: { connector: Connector }) {
  const count = connector.resources.length;
  return <Text>{count === 1 ? "1 subscription" : `${count} subscriptions`}</Text>;
}

/** The AWS account first, then the Regions it reads; none configured means every enabled Region. */
function AwsSelection({ connector }: { connector: Connector }) {
  const [account, ...regions] = connector.resources;
  return (
    <VStack gap={0.5}>
      {account && <Text><Code size="inherit">{account}</Code></Text>}
      <Text>{regions.length === 0 ? "Every enabled Region" : regions.join(", ")}</Text>
    </VStack>
  );
}

/** The one tenant an Entra connection reads; its screen names it and the accounts. */
function EntraTenant({ connector }: { connector: Connector }) {
  const count = connector.resources.length;
  return <Text>{count === 1 ? "1 tenant" : `${count} tenants`}</Text>;
}

/** Okta reads one org; its administrator roster is confirmed on the connector's own screen. */
function OktaSelection({ connector }: { connector: Connector }) {
  return (
    <VStack gap={0.5}>
      {connector.resources.map((org) => <Text key={org}><Code size="inherit">{org}</Code></Text>)}
      <Text type="supporting" color="secondary">Administrator roster on the Okta screen</Text>
    </VStack>
  );
}

function ConnectorIdentity({ connector, isNarrow }: { connector: Connector; isNarrow: boolean }) {
  return (
    <VStack gap={0.5}>
      <Mark kind="connector" id={connector.provider}><Text weight="semibold">{providerDisplay[connector.provider].label}</Text></Mark>
      <Text type="supporting">{providerDisplay[connector.provider].resources}</Text>
      {connector.provider === "github" ? <GitHubRepositories connector={connector} />
        : connector.provider === "azure" ? <AzureSubscriptions connector={connector} />
        : connector.provider === "aws" ? <AwsSelection connector={connector} />
        : connector.provider === "entra" ? <EntraTenant connector={connector} />
        : connector.provider === "okta" ? <OktaSelection connector={connector} />
          : <GoogleSelection connector={connector} />}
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
        label={`Actions for ${providerDisplay[connector.provider].label}`}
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
