import { Link } from "@astryxdesign/core/Link";
import { Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { MouseEvent } from "react";
import { providerDisplay } from "../connectors/providerDisplay";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import { Region } from "../ui/Region";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CONNECTOR_STATES, connectorPeekHref } from "./display";
import type { CoverageConnector } from "./transport";

function isPlainLinkClick(event: MouseEvent): boolean {
  return !event.defaultPrevented
    && event.button === 0
    && !event.metaKey
    && !event.ctrlKey
    && !event.shiftKey
    && !event.altKey;
}

function testCount(connector: CoverageConnector) {
  return connector.tests.length === 1 ? "1 test" : `${connector.tests.length} tests`;
}

function Connection({ connector }: { connector: CoverageConnector }) {
  const { health, detail } = CONNECTOR_STATES[connector.state];
  return <ConnectorHealthText state={health} reason={detail} />;
}

function LastCompleteRun({ connector }: { connector: CoverageConnector }) {
  return connector.lastCompleteRunAt
    ? <Text><DateText value={connector.lastCompleteRunAt} withTime /></Text>
    : <Text color="secondary">None yet</Text>;
}

/** Every connector the release supports, each opening its tests, controls and requirements in a peek. */
export default function ConnectorList({ connectors, opened, isNarrow, onOpen }: {
  connectors: CoverageConnector[];
  opened: CoverageConnector["provider"] | undefined;
  isNarrow: boolean;
  onOpen?: (provider: CoverageConnector["provider"]) => void;
}) {
  const name = (connector: CoverageConnector) => (
    <VStack gap={1}>
      <Mark kind="connector" id={connector.provider}>
        <Link
          href={connectorPeekHref(connector.provider)}
          hasUnderline
          aria-current={connector.provider === opened ? "true" : undefined}
          onClick={onOpen ? (event) => {
            if (!isPlainLinkClick(event)) return;
            event.preventDefault();
            onOpen(connector.provider);
          } : undefined}
        >
          {providerDisplay[connector.provider].label}
        </Link>
      </Mark>
      {isNarrow && <Connection connector={connector} />}
      {isNarrow && <Text type="supporting" color="secondary">{testCount(connector)}</Text>}
    </VStack>
  );
  const columns: TableColumn<CoverageConnector>[] = isNarrow
    ? [{ key: "connector", header: "Connector", renderCell: name }]
    : [
      { key: "connector", header: "Connector", renderCell: name },
      { key: "connection", header: "Connection", renderCell: (connector) => <Connection connector={connector} /> },
      { key: "tests", header: "Tests", renderCell: (connector) => <Text hasTabularNumbers>{testCount(connector)}</Text> },
      { key: "lastRun", header: "Last complete run", renderCell: (connector) => <LastCompleteRun connector={connector} /> },
    ];
  return (
    <Region title="Connectors" meta={connectors.length === 1 ? "1 connector" : `${connectors.length} connectors`}
      description="Every connector this release supports, whether or not it is connected.">
      <Table aria-label="Connectors" data={connectors} idKey="provider" density="compact" dividers="rows" hasHover
        verticalAlign="middle" columns={columns} />
    </Region>
  );
}
