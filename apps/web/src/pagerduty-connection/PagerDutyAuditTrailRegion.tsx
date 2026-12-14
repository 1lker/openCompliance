import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Facts, Region } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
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
  if (audit.planGated) return "Not on this plan";
  if (audit.coverageReasons.length === 0) return undefined;
  return reasonText(audit.coverageReasons);
}

/**
 * Concise summary of PagerDuty's plan-gated Admin Audit Records API availability check.
 */
export default function PagerDutyAuditTrailRegion({ connection }: { connection: PagerdutyConnection }) {
  const run = connection.latestRun;
  const audit = run?.auditTrail ?? null;

  return (
    <Region
      title="Audit trail"
      description="Checks whether PagerDuty's Admin Audit Records API is included on this account's plan and readable."
      actions={<ActionLink href={testHref(AUDIT_TRAIL_RULE_ID)} label="Test details" />}
    >
      <Facts placement="page" aria-label="Audit trail summary">
        <MetadataListItem label="Status">
          <CheckResultBadge result={audit ? audit.outcome : "not_run"} />
        </MetadataListItem>
        <MetadataListItem label="Coverage">
          {audit ? (
            <CoverageText coverage={COVERAGE_KINDS[audit.coverage]} detail={auditCoverageDetail(audit)} />
          ) : (
            <Text color="secondary">Not run yet</Text>
          )}
        </MetadataListItem>
        <MetadataListItem label="Records read">
          {!audit
            ? <Text color="secondary">Not run yet</Text>
            : audit.planGated
              ? <Text color="secondary">Not on this plan</Text>
              : audit.coverage === "complete"
                ? <Text hasTabularNumbers>{String(audit.recordCount)}</Text>
                : <Text color="secondary">Not read</Text>}
        </MetadataListItem>
        <MetadataListItem label="Latest event">
          {audit?.latestExecutionTime ? (
            <DateText value={audit.latestExecutionTime} withTime />
          ) : audit?.planGated ? (
            <Text color="secondary">Not on this plan</Text>
          ) : audit && audit.coverage === "complete" ? (
            <Text color="secondary">None in window</Text>
          ) : (
            <Text color="secondary">Not available</Text>
          )}
        </MetadataListItem>
      </Facts>

      {audit?.summary && <Text color="secondary">{audit.summary}</Text>}
    </Region>
  );
}
