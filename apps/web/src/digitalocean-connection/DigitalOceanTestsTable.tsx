import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { TestResultCell } from "../ui/status/TestResultCell";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { DigitalOceanTestRow } from "./catalog";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

function resourceCountText(row: DigitalOceanTestRow): string | null {
  if (row.evaluatedCount === null || row.evaluatedCount === 0) return null;
  const base = connectorText("providers.digitalocean.resourcesTotal", { count: row.evaluatedCount, amount: connectorCount(row.evaluatedCount) });
  if (row.failingCount && row.failingCount > 0) return connectorText("providers.digitalocean.failing", { v0: base, v1: row.failingCount });
  return base;
}

/** The 32 automated DigitalOcean posture tests and their latest recorded result. */
export default function DigitalOceanTestsTable({
  rows,
  finishedAt,
  running,
}: {
  rows: readonly DigitalOceanTestRow[];
  finishedAt: string | null;
  running: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <ConnectorTestsTable
      label={t("providers.digitalocean.digitaloceanTests")}
      running={running}
      rows={rows.map((row) => ({
        ...row,
        result: row.outcome,
        checkedAt: row.checkId ? finishedAt : null,
        facts: [resourceCountText(row)],
      }))}
    />
  );
}
