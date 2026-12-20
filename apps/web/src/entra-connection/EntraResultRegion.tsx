import { ConnectorTestsRegion } from "../connectors/ConnectorTestsRegion";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { Facts } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { type CheckResult } from "../ui/status/CheckResultBadge";
import { type Coverage } from "../ui/status/CoverageText";
import type { EntraConnection, EntraEvidence, EntraResult } from "./transport";
import type { EntraCatalogState } from "./useEntraConnection";

const coverageKinds: Record<EntraResult["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function partText({ satisfied, total }: EntraEvidence["capability"]) {
  if (total === 0) return connectorText("providers.entra.noAccountEvaluated");
  return connectorText("providers.entra.accountCount", { count: total, amount: connectorCount(total), satisfied: connectorCount(satisfied) });
}

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry, tenantId: string | null): TestScopeState | undefined {
  if (entry.scopes.length === 0) return undefined;
  const scopes = tenantId === null
    ? entry.scopes
    : entry.scopes.filter((scope) => scope.targetId === tenantId);
  if (scopes.length === 0) return undefined;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

type RowOutcome = {
  result: CheckResult;
  coverage: Coverage;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  checkedAt: string;
  checkId: string | null;
};

type TestRow = {
  ruleId: string;
  title: string;
  outcome: RowOutcome | null;
};

function buildTestRows(
  connection: EntraConnection,
  catalogEntries?: readonly TestCatalogEntry[],
): TestRow[] {
  const primaryOutcome: RowOutcome | null = connection.result
    ? {
      result: connection.result.result,
      coverage: coverageKinds[connection.result.coverage],
      coverageReasons: connection.result.coverageReasons.filter((reason) =>
        reason !== "unconfirmed_roster" || !connection.result?.evidence?.differences.length),
      checkedAt: connection.result.checkedAt,
      checkId: connection.result.checkId,
    }
    : null;
  const rows: TestRow[] = [{
    ruleId: connection.test.ruleId,
    title: connection.test.title,
    outcome: primaryOutcome,
  }];
  const seen = new Set<string>([connection.test.ruleId]);

  for (const entry of catalogEntries ?? []) {
    if (entry.provider !== "entra" || seen.has(entry.ruleId)) continue;
    seen.add(entry.ruleId);
    const scope = latestScope(entry, connection.tenantId);
    rows.push({
      ruleId: entry.ruleId,
      title: entry.title,
      outcome: scope
        ? {
          result: scope.result,
          coverage: coverageKinds[scope.coverage],
          coverageReasons: scope.coverageReasons,
          unsetSettings: scope.unsetSettings,
          checkedAt: scope.checkedAt,
          checkId: scope.checkId,
        }
        : null,
    });
  }
  return rows;
}

/** Two-item summary strip for `Selected accounts`: MFA capability and MFA enforcement counts. */
export function EntraAccountCounts({ evidence }: { evidence: EntraEvidence }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Facts placement="page">
      <MetadataListItem label={t("providers.entra.mfaCapable")}>{partText(evidence.capability)}</MetadataListItem>
      <MetadataListItem label={t("providers.entra.mfaEnforced")}>{partText(evidence.enforcement)}</MetadataListItem>
    </Facts>
  );
}

/** The Tests table (DESIGN.md pattern 18) for Microsoft Entra ID and Microsoft 365 checks. */
export default function EntraResultRegion({
  connection,
  catalogEntries,
  catalogState = "ready",
}: {
  connection: EntraConnection;
  catalogEntries?: readonly TestCatalogEntry[];
  catalogState?: EntraCatalogState;
}) {
  const { t } = useTranslation("evidence-connectors");
  const running = connection.lastRun?.running ?? false;
  const rows = buildTestRows(connection, catalogEntries);

  const scheduleOn = connection.schedule?.enabled ?? false;
  const anyOutcome = rows.some((row) => row.outcome !== null);
  return (
    <ConnectorTestsRegion
      isDescriptionShown
      running={running}
      description={!anyOutcome
        ? running
          ? t("providers.common.theFirstRunIsInProgressResultsAppear")
          : scheduleOn
            ? t("providers.entra.noResultYetTheFirstScheduledRunRecords3")
            : t("providers.entra.noResultYetRunNowOrEnableThe3")
        : t("providers.entra.theLatestResultsForTheTenantOpenA")}
    >
      <ConnectorTestsTable
        label={t("providers.entra.microsoftEntraIDTests")}
        labels={{ openCheck: t("providers.common.openCheck2") }}
        running={running}
        rows={rows.map(({ ruleId, title, outcome }) => ({
          ruleId, title, result: outcome?.result ?? "not_run",
          checkedAt: outcome?.checkedAt ?? null, checkId: outcome?.checkId ?? null,
          coverage: outcome?.coverage, coverageReasons: outcome?.coverageReasons, unsetSettings: outcome?.unsetSettings,
        }))}
      />
      {catalogState === "loading" && (
        <RegionSkeleton label={t("providers.entra.loadingAdditionalMicrosoftEntraIDAndMicrosoft365")} />
      )}
    </ConnectorTestsRegion>
  );
}
