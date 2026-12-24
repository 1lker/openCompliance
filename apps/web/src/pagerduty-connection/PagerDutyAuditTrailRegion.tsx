import { CountedResult, useCountedRow } from "../connectors/countedRows";
import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Facts, Region } from "../ui/layout";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import {
  AUDIT_TRAIL_RULE_ID,
  type PagerdutyAuditTrailAssessment,
  type PagerdutyConnection,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

const COVERAGE_KINDS: Record<PagerdutyAuditTrailAssessment["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function auditCoverageDetail(audit: PagerdutyAuditTrailAssessment): string | undefined {
  if (audit.planGated) return connectorText("providers.pagerduty.notOnThisPlan");
  if (audit.coverageReasons.length === 0) return undefined;
  return reasonText(audit.coverageReasons);
}

/**
 * Concise summary of PagerDuty's plan-gated Admin Audit Records API availability check.
 */
export default function PagerDutyAuditTrailRegion({ connection }: { connection: PagerdutyConnection }) {
  const { t } = useTranslation("evidence-connectors");
  const run = connection.latestRun;
  const audit = run?.auditTrail ?? null;
  const status = useCountedRow()({
    ruleId: AUDIT_TRAIL_RULE_ID,
    title: t("providers.pagerduty.auditTrail"),
    result: (audit?.outcome ?? "not_run") as CheckResult,
    checkedAt: audit && run ? run.finishedAt : null,
    checkId: audit && run ? run.auditTrailCheckId || null : null,
  });

  return (
    <Region
      title={t("providers.pagerduty.auditTrail")}
      description={t("providers.pagerduty.checksWhetherPagerDutySAdminAuditRecordsAPI")}
      actions={<ActionLink href={testHref(AUDIT_TRAIL_RULE_ID)} label={t("providers.pagerduty.testDetails")} />}
    >
      <Facts placement="page" aria-label={t("providers.pagerduty.auditTrailSummary")}>
        <MetadataListItem label={t("providers.common.status")}>
          <CountedResult row={status} />
        </MetadataListItem>
        <MetadataListItem label={t("providers.pagerduty.coverage")}>
          {audit ? (
            <CoverageText coverage={COVERAGE_KINDS[audit.coverage]} detail={auditCoverageDetail(audit)} />
          ) : (
            <Text color="secondary">{t("providers.common.notRunYet")}</Text>
          )}
        </MetadataListItem>
        <MetadataListItem label={t("providers.pagerduty.recordsRead")}>
          {!audit
            ? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
            : audit.planGated
              ? <Text color="secondary">{t("providers.pagerduty.notOnThisPlan")}</Text>
              : audit.coverage === "complete"
                ? <Text hasTabularNumbers>{String(audit.recordCount)}</Text>
                : <Text color="secondary">{t("providers.common.notRead")}</Text>}
        </MetadataListItem>
        <MetadataListItem label={t("providers.pagerduty.latestEvent")}>
          {audit?.latestExecutionTime ? (
            <DateText value={audit.latestExecutionTime} withTime />
          ) : audit?.planGated ? (
            <Text color="secondary">{t("providers.pagerduty.notOnThisPlan")}</Text>
          ) : audit && audit.coverage === "complete" ? (
            <Text color="secondary">{t("providers.pagerduty.noneInWindow")}</Text>
          ) : (
            <Text color="secondary">{t("providers.common.notAvailable")}</Text>
          )}
        </MetadataListItem>
      </Facts>

      {audit?.summary && <Text color="secondary">{audit.summary}</Text>}
    </Region>
  );
}
