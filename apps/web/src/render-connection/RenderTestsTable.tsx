import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { useTranslation } from "react-i18next";
import type { RenderTestRow } from "./rules";

/** Compact log table of all Render tests, stacking cleanly into one column below 640 px. */
export function RenderTestsTable({
  rows,
  finishedAt,
  running,
}: {
  rows: readonly RenderTestRow[];
  finishedAt: string | null;
  running: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <ConnectorTestsTable
      label={t("providers.render.renderTests")}
      checkAction="always"
      running={running}
      rows={rows.map((row) => ({
        ...row,
        result: row.outcome,
        checkedAt: row.checkId ? finishedAt : null,
      }))}
    />
  );
}
