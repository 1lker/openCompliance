import { useTranslation } from "react-i18next";
import { connectorCount, connectorText, searchText } from "../connectors/connectorText";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo, useState } from "react";
import { CONNECTOR_CATEGORY_LABELS, providerDisplay } from "../connectors/providerDisplay";
import { DateText } from "../ui/DateText";
import { ContentStack, EmptyState, FilterBar, FilterFooter, Region, RegisterTable, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import { connectionStatus, connectorPeekHref, settingsMissing } from "./display";
import {
  coverageSummaryLabel,
  formatFrameworkSummary,
  summarizeConnectorCoverage,
  testCountLabel,
} from "./summary";
import type { CoverageConnector } from "./transport";

function Connection({ connector, size }: { connector: CoverageConnector; size?: StatusTextSize }) {
  const { health, detail } = connectionStatus(connector);
  return <ConnectorHealthText state={health} reason={detail} size={size} />;
}

function LastCompleteRun({ connector }: { connector: CoverageConnector }) {
  const { t } = useTranslation("evidence-connectors");
  return connector.lastCompleteRunAt
    ? <Text><DateText value={connector.lastCompleteRunAt} withTime /></Text>
    : <Text color="secondary">{t(settingsMissing(connector) ? "connectors.lastRunIncomplete" : "connectors.noRuns")}</Text>;
}

function CoverageCell({ connector, hasFrameworks }: { connector: CoverageConnector; hasFrameworks: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const summary = summarizeConnectorCoverage(connector);
  const frameworkSummary = formatFrameworkSummary(summary.frameworks);
  return (
    <TightStack>
      <Text hasTabularNumbers>{testCountLabel(summary.testCount)}</Text>
      {frameworkSummary ? (
        <Text type="supporting" color="secondary" hasTabularNumbers>{frameworkSummary}</Text>
      ) : hasFrameworks ? (
        <Text type="supporting" color="secondary">{t("connectors.noMappedRequirementsDetail")}</Text>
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
  const { t, i18n } = useTranslation("evidence-connectors");
  const [query, setQuery] = useState("");
  const language = i18n.language;
  const needle = searchText(query.trim(), language);
  const filteredConnectors = useMemo(() => {
    if (!needle) return connectors;
    return connectors.filter((connector) => {
      const display = providerDisplay[connector.provider];
      const categoryLabel = CONNECTOR_CATEGORY_LABELS[display.category];
      return searchText(`${display.label} ${display.resources} ${categoryLabel} ${connector.provider.replaceAll("_", " ")}`, language).includes(needle);
    });
  }, [connectors, needle, language]);
  const countText = needle
    ? connectorText("connectors.filtered", { count: connectors.length, shown: connectorCount(filteredConnectors.length), number: connectorCount(connectors.length) })
    : connectorText("connectors.total", { count: connectors.length, number: connectorCount(connectors.length) });

  const nameLink = (connector: CoverageConnector) => (
    <Mark kind="connector" id={connector.provider}>
      <Link
        href={connectorPeekHref(connector.provider)}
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
    header: t("connectors.connector"),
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
    { key: "connector", header: t("connectors.connector"), renderCell: nameLink },
    { key: "connection", header: t("connectors.connection"), renderCell: (connector) => <Connection connector={connector} /> },
    { key: "covers", header: t("connectors.covers"), renderCell: (connector) => <CoverageCell connector={connector} hasFrameworks={hasFrameworks} /> },
    { key: "lastRun", header: t("connectors.lastCompleteRun"), renderCell: (connector) => <LastCompleteRun connector={connector} /> },
  ];
  return (
    <Region title={t("connectors.connectors")}>
      <ContentStack>
        <FilterBar label={t("connectors.filterConnectors")} count={countText}>
          <TextInput
            label={t("connectors.searchConnectors")}
            isLabelHidden
            placeholder={t("connectors.searchConnectors")}
            startIcon="search"
            hasClear
            value={query}
            onChange={setQuery}
          />
        </FilterBar>
        <RegisterTable
          kind="records"
          aria-label={t("connectors.connectors")}
          data={filteredConnectors}
          idKey="provider"
          columns={columns}
          narrowColumns={narrowColumns}
          emptyState={(
            <EmptyState
              variant="no-results"
              placement="region"
              action={<Button label={t("connectors.clearSearch")} variant="secondary" onClick={() => setQuery("")} />}
            >
              {t("connectors.noConnectorsMatch")}
            </EmptyState>
          )}
        />
        <FilterFooter total={connectors.length} matching={filteredConnectors.length}
          onClear={filteredConnectors.length ? () => setQuery("") : undefined} />
      </ContentStack>
    </Region>
  );
}
