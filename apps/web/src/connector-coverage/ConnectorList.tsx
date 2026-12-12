import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo, useState } from "react";
import { CONNECTOR_CATEGORY_LABELS, providerDisplay } from "../connectors/providerDisplay";
import { DateText } from "../ui/DateText";
import { ContentStack, FilterBar, Region, RegisterTable, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import { CONNECTOR_STATES, connectorPeekHref } from "./display";
import {
  coverageSummaryLabel,
  formatFrameworkSummary,
  summarizeConnectorCoverage,
  testCountLabel,
} from "./summary";
import type { CoverageConnector } from "./transport";

function Connection({ connector, size }: { connector: CoverageConnector; size?: StatusTextSize }) {
  const { health, detail } = CONNECTOR_STATES[connector.state];
  return <ConnectorHealthText state={health} reason={detail} size={size} />;
}

function LastCompleteRun({ connector }: { connector: CoverageConnector }) {
  return connector.lastCompleteRunAt
    ? <Text><DateText value={connector.lastCompleteRunAt} withTime /></Text>
    : <Text color="secondary">No runs</Text>;
}

function CoverageCell({ connector, hasFrameworks }: { connector: CoverageConnector; hasFrameworks: boolean }) {
  const summary = summarizeConnectorCoverage(connector);
  const frameworkSummary = formatFrameworkSummary(summary.frameworks);
  return (
    <TightStack>
      <Text hasTabularNumbers>{testCountLabel(summary.testCount)}</Text>
      {frameworkSummary ? (
        <Text type="supporting" color="secondary" hasTabularNumbers>{frameworkSummary}</Text>
      ) : hasFrameworks ? (
        <Text type="supporting" color="secondary">No mapped requirements</Text>
      ) : null}
    </TightStack>
  );
}

/**
 * Searchable connector test-coverage list for roles without access to All connectors,
 * each opening its tests, controls and requirements in a non-modal peek.
 */
export default function ConnectorList({ connectors, hasFrameworks, opened, onOpen }: {
  connectors: CoverageConnector[];
  hasFrameworks: boolean;
  opened: CoverageConnector["provider"] | undefined;
  onOpen?: (provider: CoverageConnector["provider"]) => void;
}) {
  const [query, setQuery] = useState("");
  const needle = query.trim().toLowerCase();
  const filteredConnectors = useMemo(() => {
    if (!needle) return connectors;
    return connectors.filter((connector) => {
      const display = providerDisplay[connector.provider];
      const categoryLabel = CONNECTOR_CATEGORY_LABELS[display.category];
      return `${display.label} ${display.resources} ${categoryLabel} ${connector.provider.replaceAll("_", " ")}`
        .toLowerCase()
        .includes(needle);
    });
  }, [connectors, needle]);
  const countText = needle
    ? `${filteredConnectors.length} of ${connectors.length} ${connectors.length === 1 ? "connector" : "connectors"}`
    : (connectors.length === 1 ? "1 connector" : `${connectors.length} connectors`);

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
    renderCell: (connector) => {
      const summary = summarizeConnectorCoverage(connector);
      return (
        <TightStack>
          {nameLink(connector)}
          <Connection connector={connector} size="supporting" />
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {coverageSummaryLabel(summary, hasFrameworks)}
          </Text>
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<CoverageConnector>[] = [
    { key: "connector", header: "Connector", renderCell: nameLink },
    { key: "connection", header: "Connection", renderCell: (connector) => <Connection connector={connector} /> },
    { key: "covers", header: "Covers", renderCell: (connector) => <CoverageCell connector={connector} hasFrameworks={hasFrameworks} /> },
    { key: "lastRun", header: "Last complete run", renderCell: (connector) => <LastCompleteRun connector={connector} /> },
  ];
  return (
    <Region title="Connectors" meta={connectors.length === 1 ? "1 connector" : `${connectors.length} connectors`}>
      <ContentStack>
        <FilterBar label="Filter connectors" count={countText}>
          <TextInput
            label="Search connectors"
            isLabelHidden
            placeholder="Search connectors"
            startIcon="search"
            hasClear
            value={query}
            onChange={setQuery}
          />
        </FilterBar>
        <RegisterTable
          kind="records"
          aria-label="Connectors"
          data={filteredConnectors}
          idKey="provider"
          columns={columns}
          narrowColumns={narrowColumns}
          emptyState={(
            <EmptyState
              title="No connectors match"
              headingLevel={3}
              isCompact
              description="Change or clear the search to see more connectors."
              actions={<Button label="Clear search" variant="secondary" onClick={() => setQuery("")} />}
            />
          )}
        />
      </ContentStack>
    </Region>
  );
}
