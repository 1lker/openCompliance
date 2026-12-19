import { useTranslation } from "react-i18next";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import type { DefenderTestRow } from "./defenderMeta";

export default function MicrosoftDefenderEndpointTestsTable({ rows, running }: {
  rows: readonly DefenderTestRow[];
  running: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  return <ConnectorTestsTable label={t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointTests")} rows={rows.map((row) => ({ ...row, facts: [row.scopeSummary, row.scopeDetail] }))} running={running} />;
}
