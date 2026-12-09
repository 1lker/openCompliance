import { Link } from "@astryxdesign/core/Link";
import { type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { providerDisplay } from "../connectors/providerDisplay";
import { DateText } from "../ui/DateText";
import { Region, RegisterTable, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import { CONNECTOR_STATES, connectorPeekHref } from "./display";
import type { CoverageConnector } from "./transport";

function testCount(connector: CoverageConnector) {
  return connector.tests.length === 1 ? "1 test" : `${connector.tests.length} tests`;
}

function Connection({ connector, size }: { connector: CoverageConnector; size?: StatusTextSize }) {
  const { health, detail } = CONNECTOR_STATES[connector.state];
  return <ConnectorHealthText state={health} reason={detail} size={size} />;
}

function LastCompleteRun({ connector }: { connector: CoverageConnector }) {
  return connector.lastCompleteRunAt
    ? <Text><DateText value={connector.lastCompleteRunAt} withTime /></Text>
    : <Text color="secondary">None yet</Text>;
}

/** Every connector the release supports, each opening its tests, controls and requirements in a peek. */
export default function ConnectorList({ connectors, opened, onOpen }: {
  connectors: CoverageConnector[];
  opened: CoverageConnector["provider"] | undefined;
  onOpen?: (provider: CoverageConnector["provider"]) => void;
}) {
  const nameLink = (connector: CoverageConnector) => (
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
  );
  const narrowColumns: TableColumn<CoverageConnector>[] = [{
    key: "connector",
    header: "Connector",
    renderCell: (connector) => (
      <TightStack>
        {nameLink(connector)}
        <Connection connector={connector} size="supporting" />
        <Text type="supporting" color="secondary">{testCount(connector)}</Text>
      </TightStack>
    ),
  }];
  const columns: TableColumn<CoverageConnector>[] = [
    { key: "connector", header: "Connector", renderCell: nameLink },
    { key: "connection", header: "Connection", renderCell: (connector) => <Connection connector={connector} /> },
    { key: "tests", header: "Tests", renderCell: (connector) => <Text hasTabularNumbers>{testCount(connector)}</Text> },
    { key: "lastRun", header: "Last complete run", renderCell: (connector) => <LastCompleteRun connector={connector} /> },
  ];
  return (
    <Region title="Connectors" meta={connectors.length === 1 ? "1 connector" : `${connectors.length} connectors`}
      description="Every connector this release supports, whether or not it is connected.">
      <RegisterTable
        kind="records"
        aria-label="Connectors"
        data={connectors}
        idKey="provider"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}
