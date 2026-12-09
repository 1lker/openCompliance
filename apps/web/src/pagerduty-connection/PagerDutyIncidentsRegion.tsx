import { Link } from "@astryxdesign/core/Link";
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

const DEFAULT_LOOKBACK_DAYS = 30;

function daysText(days: number): string {
  return days === 1 ? "1 day" : `${days} days`;
}

function majorRuleText(priorities: readonly string[] | null): string {
  if (!priorities || priorities.length === 0) return "High urgency";
  return priorities.join(", ");
}

function urgencyLabel(row: PagerdutyIncidentOverviewRow): string {
  if (row.priorityName) return row.priorityName;
  return row.urgency.toLowerCase() === "high" ? "High urgency" : "Low urgency";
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
  if (planGated) return "Not on this plan";
  if (!reviewsComplete || row.reviewStatus === null) return "Not evaluated";
  if (row.reviewStatus === "missing_review") return "No review";
  if (row.actionItemsTotal === 0) return "No follow-ups";
  return `${row.actionItemsCompleted} of ${row.actionItemsTotal} completed`;
}

function notEvaluatedReason(connection: PagerdutyConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect PagerDuty to read incidents and post-incident reviews."
      : "No run yet. Choose Run now to read PagerDuty incidents, acknowledgement and resolution times, and post-incident reviews.";
  }
  if (run.failure !== null) {
    switch (run.failure) {
      case "rate_limited":
        return "PagerDuty rate-limited token issuance, so incidents were not evaluated.";
      case "token_unavailable":
        return "PagerDuty could not be reached, so incidents were not evaluated.";
      case "secret_unreadable":
      case "token_refused":
        return "The latest run could not authenticate with PagerDuty, so incidents were not evaluated.";
    }
  }
  const reasons = run.incidentTimings.coverageReasons;
  if (reasons.includes("missing_permission")) {
    return "PagerDuty refused the incidents.read scope, so incidents were not evaluated.";
  }
  if (reasons.includes("rate_limit")) {
    return "PagerDuty rate-limited the incident listing or log entries, so incidents were not evaluated.";
  }
  if (reasons.includes("pagination_gap")) {
    return "The incident listing ended before all pages were read, so incidents were not evaluated.";
  }
  return "The latest run did not read PagerDuty incidents in full.";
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
  const narrowColumns: TableColumn<PagerdutyIncidentOverviewRow>[] = [{
    key: "incident",
    header: "Incident",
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
        ? "No follow-ups"
        : `Follow-ups: ${row.actionItemsCompleted} of ${row.actionItemsTotal} completed`;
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
              <Text type="supporting" color="secondary">Times and review not evaluated</Text>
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
      header: "Incident",
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <Text weight="semibold"><BreakAtSeparators value={incidentHeading(row)} /></Text>
          <InlineFacts
            items={[
              row.serviceName,
              urgencyLabel(row),
              row.majorIncident ? "Major incident" : null,
            ]}
          />
        </TightStack>
      ),
    },
    {
      key: "timing",
      header: "Lifecycle times",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <LifecycleText kind="pagerduty_timing" state={timingStateFor(row)} />
          <InlineFacts
            items={[
              <>Created <DateText value={row.createdAt} withTime /></>,
              row.acknowledgedAt ? <>Acknowledged <DateText value={row.acknowledgedAt} withTime /></> : null,
              row.resolvedAt ? <>Resolved <DateText value={row.resolvedAt} withTime /></> : null,
            ]}
          />
        </TightStack>
      ),
    },
    {
      key: "review",
      header: "Post-incident review",
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (row) => <LifecycleText kind="pagerduty_review" state={reviewStateFor(row, planGated, reviewsComplete)} />,
    },
    {
      key: "followUps",
      header: "Follow-ups",
      width: proportional(0.8, { minWidth: 0 }),
      renderCell: (row) => {
        const text = followUpsText(row, planGated, reviewsComplete);
        if (!text) return <Text color="secondary">Not required</Text>;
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
      aria-label="PagerDuty incidents"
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
      ? `${run.incidentTimings.totalIncidents} ${run.incidentTimings.totalIncidents === 1 ? "incident" : "incidents"} in ${daysText(timingLookbackDays)} · reviews ${daysText(reviewLookbackDays)}`
      : `${run.incidentTimings.totalIncidents} ${run.incidentTimings.totalIncidents === 1 ? "incident" : "incidents"} in ${daysText(timingLookbackDays)}`
    : undefined;

  return (
    <Region
      title="Incidents and post-incident reviews"
      meta={meta}
      description="Incidents in the lookback window with acknowledgement and resolution times, post-incident review status and follow-up completion."
      actions={(
        <InlineRow>
          <Link href={testHref(INCIDENT_TIMINGS_RULE_ID)} hasUnderline>Timing settings</Link>
          <Link href={testHref(POST_INCIDENT_REVIEWS_RULE_ID)} hasUnderline>Review settings</Link>
        </InlineRow>
      )}
    >
      <Facts placement="page" aria-label="Incident and review settings">
        {!lookbacksDiffer && (
          <MetadataListItem label="Lookback window">{daysText(timingLookbackDays)}</MetadataListItem>
        )}
        {lookbacksDiffer && (
          <MetadataListItem label="Timing lookback">{daysText(timingLookbackDays)}</MetadataListItem>
        )}
        {lookbacksDiffer && (
          <MetadataListItem label="Review lookback">{daysText(reviewLookbackDays)}</MetadataListItem>
        )}
        <MetadataListItem label="Major incidents">
          <BreakAtSeparators value={majorRuleText(parameters.majorIncidentPriorities)} />
        </MetadataListItem>
        <MetadataListItem label="Incidents in window">
          {timingsComplete ? String(run.incidentTimings.totalIncidents) : "Not evaluated"}
        </MetadataListItem>
        <MetadataListItem label="Major reviews">
          {planGated
            ? "Not on this plan"
            : reviewsComplete
              ? `${run.postIncidentReviews.completedReviews} of ${run.postIncidentReviews.majorIncidents} completed`
              : "Not evaluated"}
        </MetadataListItem>
      </Facts>

      {planGated && (
        <Text color="secondary">
          Post-incident reviews are not on this PagerDuty plan, so the post-incident review check records insufficient evidence.
        </Text>
      )}

      {!timingsComplete && incidents.length === 0 ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : incidents.length > 0 ? (
        <IncidentsTable incidents={incidents} planGated={planGated} reviewsComplete={reviewsComplete} />
      ) : (
        <Text color="secondary">No incidents occurred in the observed lookback window.</Text>
      )}
    </Region>
  );
}
