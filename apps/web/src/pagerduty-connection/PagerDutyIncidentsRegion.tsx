import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, InlineRow, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText, type LifecycleState } from "../ui/status/LifecycleText";
import {
  INCIDENT_TIMINGS_RULE_ID,
  POST_INCIDENT_REVIEWS_RULE_ID,
  type PagerdutyConnection,
  type PagerdutyIncidentOverviewRow,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

const DEFAULT_LOOKBACK_DAYS = 30;

function daysText(days: number): string {
  return connectorText("providers.common.days2", { count: days, amount: formatCount(days) });
}

function majorRuleText(priorities: readonly string[] | null): string {
  if (!priorities || priorities.length === 0) return connectorText("providers.pagerduty.highUrgency");
  return priorities.join(", ");
}

function urgencyLabel(row: PagerdutyIncidentOverviewRow): string {
  if (row.priorityName) return row.priorityName;
  return row.urgency.toLowerCase() === "high" ? connectorText("providers.pagerduty.highUrgency") : connectorText("providers.pagerduty.lowUrgency");
}

function incidentHeading(row: PagerdutyIncidentOverviewRow): string {
  return row.incidentNumber !== null ? `#${row.incidentNumber} ${row.title}` : row.title;
}

function timingStateFor(row: PagerdutyIncidentOverviewRow): LifecycleState<"pagerduty_timing"> {
  return row.timingStatus ?? "not_evaluated";
}

function reviewStateFor(
  row: PagerdutyIncidentOverviewRow,
  planGated: boolean,
  reviewsComplete: boolean,
): LifecycleState<"pagerduty_review"> {
  if (!row.majorIncident) return "not_major";
  if (row.status.toLowerCase() !== "resolved") return "not_resolved";
  if (planGated) return "plan_gated";
  if (!reviewsComplete || row.reviewStatus === null) return "not_evaluated";
  return row.reviewStatus;
}

function followUpsText(
  row: PagerdutyIncidentOverviewRow,
  planGated: boolean,
  reviewsComplete: boolean,
): string | null {
  if (!row.majorIncident || row.status.toLowerCase() !== "resolved") return null;
  if (planGated) return connectorText("providers.pagerduty.notOnThisPlan");
  if (!reviewsComplete || row.reviewStatus === null) return connectorText("providers.common.notEvaluated");
  if (row.reviewStatus === "missing_review") return connectorText("providers.pagerduty.noReview");
  if (row.actionItemsTotal === 0) return connectorText("providers.pagerduty.noFollowUps");
  return connectorText("providers.common.ofCompleted", { v0: formatCount(row.actionItemsCompleted), v1: formatCount(row.actionItemsTotal) });
}

function notEvaluatedReason(connection: PagerdutyConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.pagerduty.noRunYetReconnectPagerDutyToReadIncidents")
      : connectorText("providers.pagerduty.noRunYetChooseRunNowToRead4");
  }
  if (run.failure !== null) {
    switch (run.failure) {
      case "rate_limited":
        return connectorText("providers.pagerduty.pagerdutyRateLimitedTokenIssuanceSoIncidentsWere");
      case "token_unavailable":
        return connectorText("providers.pagerduty.pagerdutyCouldNotBeReachedSoIncidentsWere");
      case "secret_unreadable":
      case "token_refused":
        return connectorText("providers.pagerduty.theLatestRunCouldNotAuthenticateWithPagerDuty");
    }
  }
  const reasons = run.incidentTimings.coverageReasons;
  if (reasons.includes("missing_permission")) {
    return connectorText("providers.pagerduty.pagerdutyRefusedTheIncidentsReadScopeSoIncidents");
  }
  if (reasons.includes("rate_limit")) {
    return connectorText("providers.pagerduty.pagerdutyRateLimitedTheIncidentListingOrLog");
  }
  if (reasons.includes("pagination_gap")) {
    return connectorText("providers.pagerduty.theIncidentListingEndedBeforeAllPagesWere");
  }
  return connectorText("providers.pagerduty.theLatestRunDidNotReadPagerDutyIncidents");
}

function IncidentsTable({
  incidents,
  planGated,
  reviewsComplete,
}: {
  incidents: readonly PagerdutyIncidentOverviewRow[];
  planGated: boolean;
  reviewsComplete: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrowColumns: TableColumn<PagerdutyIncidentOverviewRow>[] = [{
    key: "incident",
    header: t("providers.pagerduty.incident"),
    width: proportional(1),
    renderCell: (row) => {
      const timingState = timingStateFor(row);
      const reviewState = reviewStateFor(row, planGated, reviewsComplete);
      const resolvedMajor = row.majorIncident && row.status.toLowerCase() === "resolved";
      const showFollowUps = resolvedMajor
        && !planGated
        && reviewsComplete
        && row.reviewStatus !== null
        && row.reviewStatus !== "missing_review";
      const narrowFollowUps = row.actionItemsTotal === 0
        ? t("providers.pagerduty.noFollowUps")
        : t("providers.pagerduty.followUpsOfCompleted", { v0: formatCount(row.actionItemsCompleted), v1: formatCount(row.actionItemsTotal) });
      return (
        <TightStack>
          <Text weight="semibold"><BreakAtSeparators value={incidentHeading(row)} /></Text>
          <InlineFacts
            items={[
              row.serviceName,
              urgencyLabel(row),
              <DateText key="created" value={row.createdAt} withTime />,
            ]}
          />
          <InlineRow>
            {timingState === "not_evaluated" && reviewState === "not_evaluated" ? (
              <Text type="supporting" color="secondary">{t("providers.pagerduty.timesAndReviewNotEvaluated")}</Text>
            ) : (
              <>
                <LifecycleText kind="pagerduty_timing" state={timingState} size="supporting" />
                {resolvedMajor && (
                  <LifecycleText kind="pagerduty_review" state={reviewState} size="supporting" />
                )}
                {showFollowUps && (
                  <Text
                    type="supporting"
                    color="secondary"
                    hasTabularNumbers={row.actionItemsTotal > 0}
                  >
                    {narrowFollowUps}
                  </Text>
                )}
              </>
            )}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<PagerdutyIncidentOverviewRow>[] = [
    {
      key: "incident",
      header: t("providers.pagerduty.incident"),
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <Text weight="semibold"><BreakAtSeparators value={incidentHeading(row)} /></Text>
          <InlineFacts
            items={[
              row.serviceName,
              urgencyLabel(row),
              row.majorIncident ? t("providers.pagerduty.majorIncident") : null,
            ]}
          />
        </TightStack>
      ),
    },
    {
      key: "timing",
      header: t("providers.pagerduty.lifecycleTimes"),
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <LifecycleText kind="pagerduty_timing" state={timingStateFor(row)} />
          <InlineFacts
            items={[
              <>{t("providers.common.created")} <DateText value={row.createdAt} withTime /></>,
              row.acknowledgedAt ? <>{t("providers.pagerduty.acknowledged")} <DateText value={row.acknowledgedAt} withTime /></> : null,
              row.resolvedAt ? <>{t("providers.pagerduty.resolved")} <DateText value={row.resolvedAt} withTime /></> : null,
            ]}
          />
        </TightStack>
      ),
    },
    {
      key: "review",
      header: t("providers.pagerduty.postIncidentReview"),
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (row) => <LifecycleText kind="pagerduty_review" state={reviewStateFor(row, planGated, reviewsComplete)} />,
    },
    {
      key: "followUps",
      header: t("providers.pagerduty.followUps"),
      width: proportional(0.8, { minWidth: 0 }),
      renderCell: (row) => {
        const text = followUpsText(row, planGated, reviewsComplete);
        if (!text) return <Text color="secondary">{t("providers.common.notRequired")}</Text>;
        const isCounts = row.actionItemsTotal > 0
          && !planGated
          && reviewsComplete
          && row.reviewStatus !== null
          && row.reviewStatus !== "missing_review";
        return isCounts
          ? <Text hasTabularNumbers>{text}</Text>
          : <Text color="secondary">{text}</Text>;
      },
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.pagerduty.pagerdutyIncidents")}
      data={incidents}
      idKey="incidentId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Per-incident acknowledgement/resolution timestamps, post-incident review completion,
 * and follow-up action item counts from the latest PagerDuty run.
 */
export default function PagerDutyIncidentsRegion({ connection }: { connection: PagerdutyConnection }) {
  const { t } = useTranslation("evidence-connectors");
  const { parameters, latestRun: run } = connection;
  const timingLookbackDays = run?.incidentTimings.lookbackDays
    ?? parameters.incidentLookbackDays
    ?? DEFAULT_LOOKBACK_DAYS;
  const reviewLookbackDays = run?.postIncidentReviews.lookbackDays
    ?? parameters.reviewLookbackDays
    ?? DEFAULT_LOOKBACK_DAYS;
  const lookbacksDiffer = timingLookbackDays !== reviewLookbackDays;
  const timingsComplete = run !== null && run.failure === null && run.incidentTimings.coverage === "complete";
  const reviewsComplete = run !== null && run.failure === null && run.postIncidentReviews.coverage === "complete";
  const planGated = run?.postIncidentReviews.planGated ?? false;
  const incidents = run && run.failure === null ? run.incidents : [];

  const meta = timingsComplete
    ? lookbacksDiffer
      ? t("providers.pagerduty.inReviews", { count: run.incidentTimings.totalIncidents, amount: formatCount(run.incidentTimings.totalIncidents), v2: daysText(timingLookbackDays), v3: daysText(reviewLookbackDays) })
      : t("providers.pagerduty.in", { count: run.incidentTimings.totalIncidents, amount: formatCount(run.incidentTimings.totalIncidents), v2: daysText(timingLookbackDays) })
    : undefined;

  return (
    <Region
      title={t("providers.pagerduty.incidentsAndPostIncidentReviews")}
      meta={meta}
      description={t("providers.pagerduty.incidentsInTheLookbackWindowWithAcknowledgementAnd")}
      actions={(
        <InlineRow>
          <ActionLink href={testHref(INCIDENT_TIMINGS_RULE_ID)} label={t("providers.pagerduty.timingSettings")} />
          <ActionLink href={testHref(POST_INCIDENT_REVIEWS_RULE_ID)} label={t("providers.pagerduty.reviewSettings")} />
        </InlineRow>
      )}
    >
      <Facts placement="page" aria-label={t("providers.pagerduty.incidentAndReviewSettings")}>
        {!lookbacksDiffer && (
          <MetadataListItem label={t("providers.pagerduty.lookbackWindow")}>{daysText(timingLookbackDays)}</MetadataListItem>
        )}
        {lookbacksDiffer && (
          <MetadataListItem label={t("providers.pagerduty.timingLookback")}>{daysText(timingLookbackDays)}</MetadataListItem>
        )}
        {lookbacksDiffer && (
          <MetadataListItem label={t("providers.pagerduty.reviewLookback")}>{daysText(reviewLookbackDays)}</MetadataListItem>
        )}
        <MetadataListItem label={t("providers.pagerduty.majorIncidents")}>
          <BreakAtSeparators value={majorRuleText(parameters.majorIncidentPriorities)} />
        </MetadataListItem>
        <MetadataListItem label={t("providers.pagerduty.incidentsInWindow")}>
          {timingsComplete ? String(run.incidentTimings.totalIncidents) : t("providers.common.notEvaluated")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.pagerduty.majorReviews")}>
          {planGated
            ? t("providers.pagerduty.notOnThisPlan")
            : reviewsComplete
              ? t("providers.common.ofCompleted", { v0: formatCount(run.postIncidentReviews.completedReviews), v1: formatCount(run.postIncidentReviews.majorIncidents) })
              : t("providers.common.notEvaluated")}
        </MetadataListItem>
      </Facts>

      {planGated && (
        <Text color="secondary">
          {t("providers.pagerduty.postIncidentReviewsAreNotOnThisPagerDuty")}
        </Text>
      )}

      {!timingsComplete && incidents.length === 0 ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : incidents.length > 0 ? (
        <IncidentsTable incidents={incidents} planGated={planGated} reviewsComplete={reviewsComplete} />
      ) : (
        <Text color="secondary">{t("providers.pagerduty.noIncidentsOccurredInTheObservedLookbackWindow")}</Text>
      )}
    </Region>
  );
}
