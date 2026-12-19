import { useTranslation } from "react-i18next";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import type { KnowBe4TestRow } from "./knowbe4Meta";

export default function KnowBe4TestsTable({ rows, running }: {
  rows: readonly KnowBe4TestRow[];
  running: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  return <ConnectorTestsTable label={t("providers.knowbe4.knowbe4Tests")} rows={rows} running={running} />;
}
