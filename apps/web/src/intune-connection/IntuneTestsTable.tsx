import { useTranslation } from "react-i18next";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import type { IntuneTestRow } from "./intuneMeta";

export default function IntuneTestsTable({ rows, running }: {
  rows: readonly IntuneTestRow[];
  running: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  return <ConnectorTestsTable label={t("providers.intune.microsoftIntuneTests")} rows={rows.map((row) => ({ ...row, facts: [row.scopeSummary, row.scopeDetail] }))} running={running} />;
}
