import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { useTranslation } from "react-i18next";
import { buildTestRows } from "./catalog";
import type { MongodbAtlasRun } from "./transport";

export function TestsTable({
  latestRun,
  running,
}: {
  latestRun: MongodbAtlasRun | null;
  running: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const rows = buildTestRows(latestRun);
  const finishedAt = latestRun?.finishedAt ?? null;
  return (
    <ConnectorTestsTable
      label={t("providers.mongodbAtlas.mongodbAtlasTests")}
      running={running}
      rows={rows.map((row) => ({
        ...row,
        result: row.outcome,
        checkedAt: row.checkId ? finishedAt : null,
      }))}
    />
  );
}
