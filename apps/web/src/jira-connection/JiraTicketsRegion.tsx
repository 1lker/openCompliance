import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, InlineRow, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { isHttpsLink } from "../vendors/catalog";
import { overlappingJiraAccessStatuses, overlappingJiraStatuses } from "./JiraNotice";
import {
  JIRA_ACCESS_RULE_ID,
  JIRA_RULE_ID,
  type JiraActor,
  type JiraApprovalRule,
  type JiraAssessment,
  type JiraConnection,
  type JiraLinkedPullRequest,
  type JiraTicketResult,
} from "./transport";

/** Human-readable ticket approval summary shared by Tests rows and ticket regions. */
export function approvalSummary(
  assessment: Pick<JiraAssessment, "approved" | "retrospectivelyApproved" | "sampledTickets">,
): string {
  const retrospective = assessment.retrospectivelyApproved ?? 0;
  const totalApproved = assessment.approved + retrospective;
  const base = `${totalApproved} of ${assessment.sampledTickets} approved`;
  return retrospective > 0 ? `${base} (${retrospective} retrospective)` : base;
}

function emergencyPolicyText(
  emergencyLabel: string | null,
  retrospectiveApprovalDays: number | null,
): string | null {
  if (emergencyLabel === null && retrospectiveApprovalDays === null) return null;
  if (emergencyLabel !== null && retrospectiveApprovalDays !== null) {
    return `Emergency changes labeled ${emergencyLabel} may be approved within ${daysText(retrospectiveApprovalDays)} after implementation.`;
  }
  if (emergencyLabel !== null) {
    return `Emergency change label ${emergencyLabel} is set; set a retrospective approval window to allow post-implementation emergency approvals.`;
  }
  return `Retrospective approval window is ${daysText(retrospectiveApprovalDays)}; set an emergency change label to identify emergency changes.`;
}

function daysText(days: number | null): string {
  if (days === null) return "Not set";
  return days === 1 ? "1 day" : `${days} days`;
}

function listText(values: readonly string[] | null, pluralLabel: string): string {
  if (values === null) return "Not set";
  if (values.length === 0) return "None";
  if (values.length <= 3) return values.join(", ");
  return `${values.length} ${pluralLabel}`;
}

function issueTypesText(values: readonly string[] | null): string {
  if (values === null) return "Not set";
  if (values.length === 0) return "All issue types";
  if (values.length <= 2) return values.join(", ");
  return `${values.length} issue types`;
}

function approvalRuleLabel(rule: JiraApprovalRule | null): string | null {
  if (rule === "jsm_approval_record") return "JSM approval";
  if (rule === "workflow_status_transition") return "Workflow transition";
  return null;
}

function actorText(actor: JiraActor | null): string | null {
  if (!actor) return null;
  const name = actor.displayName?.trim();
  if (name) return name;
  return actor.accountId.trim() || null;
}

function pullRequestLabel(pr: JiraLinkedPullRequest, index: number): string {
  const title = pr.title?.trim();
  if (title) return title;
  try {
    const parsed = new URL(pr.url);
    const segments = parsed.pathname.split("/").filter(Boolean);
    const tail = segments.slice(-2).join("/");
    if (tail) return tail;
  } catch {
    // Fall back to generic label below.
  }
  return `Pull request ${index + 1}`;
}

function LinkedPullRequests({ links }: { links: readonly JiraLinkedPullRequest[] }) {
  const safe = links.filter((pr) => isHttpsLink(pr.url));
  if (safe.length === 0) return null;
  return (
    <InlineRow>
      {safe.map((pr, index) => (
        <Link key={pr.url} href={pr.url} isExternalLink hasUnderline>
          {pullRequestLabel(pr, index)}
        </Link>
      ))}
    </InlineRow>
  );
}

function changeEmptyReason(connection: JiraConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect Jira Cloud to sample change tickets."
      : "No run yet. Configure settings on Tests, then choose Run now to read sampled change tickets from Jira Cloud.";
  }
  if (run.failure !== null) {
    return "The latest run could not read change tickets from Jira Cloud, so no tickets were evaluated. Fix the connection issue above and run again.";
  }
  const overlapping = overlappingJiraStatuses(connection.parameters);
  const hasUnset = run.assessment.missingParameters.length > 0
    || run.assessment.coverageReasons.includes("setting_not_set");
  const hasOverlap = run.assessment.coverageReasons.includes("overlapping_settings");
  const legacyOverlapOnly = !hasOverlap
    && run.assessment.coverageReasons.includes("setting_not_set")
    && run.assessment.missingParameters.length === 0
    && overlapping.length > 0;
  if ((hasOverlap && !hasUnset) || legacyOverlapOnly) {
    return overlapping.length > 0
      ? `Approved and implemented statuses overlap (${overlapping.join(", ")}). Make them disjoint on the test's Settings page, then run again.`
      : "Approved and implemented statuses overlapped during the latest run. Confirm they are disjoint on the test's Settings page, then run again.";
  }
  if (hasUnset && hasOverlap) {
    return overlapping.length > 0
      ? `Set the missing Jira test settings and make approved and implemented statuses disjoint (${overlapping.join(", ")}) on the test's Settings page, then run again.`
      : "Set the missing Jira test settings and confirm approved and implemented statuses are disjoint on the test's Settings page, then run again.";
  }
  if (hasUnset) {
    const missing = run.assessment.missingParameters;
    const emergencyOnly = missing.length > 0
      && missing.every((param) => param === "emergency_label" || param === "retrospective_approval_days");
    if (emergencyOnly) {
      return "Set both the emergency change label and retrospective approval window (or clear both) on the test's Settings page, then run again.";
    }
    return "Set Jira project keys, issue types, approved statuses for non-Service Management projects, implemented statuses, and the audit period on the test's Settings page, then run again.";
  }
  if (connection.scopes.some((scope) => scope.granted === false)) {
    return "Jira Cloud refused a required read scope, so no tickets were evaluated. Grant the missing scope and run again.";
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return "Jira Cloud rate-limited the ticket listing before tickets could be evaluated. Run again later.";
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return "The Jira Cloud ticket listing ended early due to a pagination gap. Run again to verify the full sample.";
  }
  if (connection.health === "revoked") {
    return "Jira Cloud refused the API credentials. Replace the server token file and run again.";
  }
  if (run.assessment.coverage !== "complete") {
    return "The latest run did not read Jira Cloud tickets in full. Run again or inspect the latest check for details.";
  }
  return "No implemented change tickets matched the configured projects, issue types, statuses, and audit period in the latest run. Confirm Browse projects access, issue security levels, and test settings, then run again.";
}

function accessEmptyReason(connection: JiraConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect Jira Cloud to sample access-request tickets."
      : "No run yet. Configure settings on Tests, then choose Run now to read sampled access-request tickets from Jira Cloud.";
  }
  if (!run.accessRequests) {
    return "The latest run predates separate access-request checks. Configure access-request test settings and choose Run again to evaluate access requests.";
  }
  if (run.failure !== null) {
    return "The latest run could not read access-request tickets from Jira Cloud, so no tickets were evaluated. Fix the connection issue above and run again.";
  }
  const { assessment } = run.accessRequests;
  const overlapping = overlappingJiraAccessStatuses(connection.accessRequestParameters);
  const hasUnset = assessment.missingParameters.length > 0
    || assessment.coverageReasons.includes("setting_not_set");
  const hasOverlap = assessment.coverageReasons.includes("overlapping_settings");
  const legacyOverlapOnly = !hasOverlap
    && assessment.coverageReasons.includes("setting_not_set")
    && assessment.missingParameters.length === 0
    && overlapping.length > 0;
  if ((hasOverlap && !hasUnset) || legacyOverlapOnly) {
    return overlapping.length > 0
      ? `Approved and access granted statuses overlap (${overlapping.join(", ")}). Make them disjoint on the access-request test's Settings page, then run again.`
      : "Approved and access granted statuses overlapped during the latest run. Confirm they are disjoint on the access-request test's Settings page, then run again.";
  }
  if (hasUnset && hasOverlap) {
    return overlapping.length > 0
      ? `Set the missing Jira access-request test settings and make approved and access granted statuses disjoint (${overlapping.join(", ")}) on the access-request test's Settings page, then run again.`
      : "Set the missing Jira access-request test settings and confirm approved and access granted statuses are disjoint on the access-request test's Settings page, then run again.";
  }
  if (hasUnset) {
    return "Set Jira access request project keys, issue types, approved statuses for non-Service Management projects, access granted statuses, and the audit period on the access-request test's Settings page, then run again.";
  }
  if (connection.scopes.some((scope) => scope.granted === false)) {
    return "Jira Cloud refused a required read scope, so no access-request tickets were evaluated. Grant the missing scope and run again.";
  }
  if (assessment.coverageReasons.includes("rate_limit")) {
    return "Jira Cloud rate-limited the ticket listing before access-request tickets could be evaluated. Run again later.";
  }
  if (assessment.coverageReasons.includes("pagination_gap")) {
    return "The Jira Cloud ticket listing ended early due to a pagination gap. Run again to verify the full sample.";
  }
  if (connection.health === "revoked") {
    return "Jira Cloud refused the API credentials. Replace the server token file and run again.";
  }
  if (assessment.coverage !== "complete") {
    return "The latest run did not read Jira Cloud access-request tickets in full. Run again or inspect the latest check for details.";
  }
  return "No granted access-request tickets matched the configured projects, issue types, statuses, and audit period in the latest run. Confirm Browse projects access, issue security levels, and test settings, then run again.";
}

type TicketTableKind = "change" | "access";

function TicketsTable({ tickets, kind }: { tickets: readonly JiraTicketResult[]; kind: TicketTableKind }) {
  const isAccess = kind === "access";
  const completionLabel = isAccess ? "Granted" : "Implemented";

  const ticketCell = (item: JiraTicketResult) => (
    <TightStack>
      <InlineRow>
        <MachineText><BreakAtSeparators value={item.key} /></MachineText>
        <Text weight="semibold">{item.title || item.key}</Text>
      </InlineRow>
      <InlineFacts items={[item.issueType, item.currentStatus, approvalRuleLabel(item.approvalRule)]} />
      <LinkedPullRequests links={item.linkedPullRequests} />
    </TightStack>
  );

  const requesterCell = (item: JiraTicketResult) => {
    const name = actorText(item.requester);
    return name ? <Text>{name}</Text> : <Text color="secondary">Missing</Text>;
  };

  const approvalCell = (item: JiraTicketResult) => {
    const approver = actorText(item.approver);
    const showDeadline = !isAccess
      && item.retrospectiveDeadline !== null
      && item.standing !== "retrospectively_approved";
    const deadlineLabel = item.standing === "emergency_approval_pending" ? "Due" : "Deadline";
    if (!approver && !item.approvalAt) {
      if (showDeadline && item.retrospectiveDeadline) {
        return (
          <TightStack>
            <Text color="secondary">None recorded</Text>
            <Text type="supporting" color="secondary">
              {deadlineLabel} <DateText value={item.retrospectiveDeadline} withTime />
            </Text>
          </TightStack>
        );
      }
      return <Text color="secondary">None recorded</Text>;
    }
    return (
      <TightStack>
        {approver && <Text>{approver}</Text>}
        {item.approvalAt && <DateText value={item.approvalAt} withTime />}
        {showDeadline && item.retrospectiveDeadline && (
          <Text type="supporting" color="secondary">
            {deadlineLabel} <DateText value={item.retrospectiveDeadline} withTime />
          </Text>
        )}
      </TightStack>
    );
  };

  const completionCell = (item: JiraTicketResult) => (
    item.implementedAt
      ? <DateText value={item.implementedAt} withTime />
      : <Text color="secondary">Not recorded</Text>
  );

  const standingCell = (item: JiraTicketResult) => (
    <LifecycleText
      kind="ticketing_approval"
      state={item.standing}
      detail={!isAccess && item.emergencyLabelMatched && item.standing !== "approved"
        ? `Emergency: ${item.emergencyLabelMatched}`
        : undefined}
    />
  );

  const narrowColumns: TableColumn<JiraTicketResult>[] = [{
    key: "ticket",
    header: "Ticket",
    width: proportional(1),
    renderCell: (item) => {
      const requester = actorText(item.requester);
      const approver = actorText(item.approver);
      const safeLinks = item.linkedPullRequests.filter((pr) => isHttpsLink(pr.url));
      const deadlineLabel = item.standing === "emergency_approval_pending" ? "Due" : "Deadline";
      const approvalFact = approver && item.approvalAt
        ? <>Approved by {approver}, <DateText value={item.approvalAt} withTime /></>
        : approver
          ? `Approved by ${approver}`
          : item.approvalAt
            ? <>Approved <DateText value={item.approvalAt} withTime /></>
            : !isAccess && item.retrospectiveDeadline && item.standing !== "retrospectively_approved"
              ? <>{deadlineLabel} <DateText value={item.retrospectiveDeadline} withTime /></>
              : null;
      return (
        <TightStack>
          <InlineRow>
            <MachineText><BreakAtSeparators value={item.key} /></MachineText>
            <Text weight="semibold">{item.title || item.key}</Text>
          </InlineRow>
          <InlineFacts
            items={[
              requester ? `Requester ${requester}` : "Requester missing",
              approvalFact,
              item.implementedAt ? <>{completionLabel} <DateText value={item.implementedAt} withTime /></> : null,
            ]}
          />
          <InlineRow>
            {standingCell(item)}
            {safeLinks.map((pr, index) => (
              <Link key={pr.url} href={pr.url} isExternalLink hasUnderline>
                {pullRequestLabel(pr, index)}
              </Link>
            ))}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<JiraTicketResult>[] = [
    { key: "ticket", header: "Ticket", width: proportional(1.6, { minWidth: 0 }), renderCell: ticketCell },
    { key: "requester", header: "Requester", width: proportional(1.0, { minWidth: 0 }), renderCell: requesterCell },
    { key: "approval", header: "Approval", width: proportional(1.2, { minWidth: 0 }), renderCell: approvalCell },
    { key: "implemented", header: completionLabel, width: proportional(1.0, { minWidth: 0 }), renderCell: completionCell },
    { key: "standing", header: "Status", width: proportional(1.1, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={isAccess ? "Jira Cloud sampled access requests" : "Jira Cloud sampled change tickets"}
      data={tickets}
      idKey="key"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Resolved test parameters and sampled Jira Cloud change tickets from the latest run.
 */
export default function JiraTicketsRegion({
  connection,
}: {
  connection: JiraConnection;
}) {
  const { parameters, latestRun: run } = connection;
  const assessment = run && (run.failure === null || run.assessment.tickets.length > 0)
    ? run.assessment
    : null;
  const tickets = assessment ? assessment.tickets : [];
  const meta = assessment
    && run?.failure === null
    && hasCompleteCollection(assessment)
    && assessment.sampledTickets > 0
    ? approvalSummary(assessment)
    : undefined;
  const emergencyPolicy = emergencyPolicyText(parameters.emergencyLabel, parameters.retrospectiveApprovalDays);

  return (
    <Region
      title="Change tickets"
      meta={meta}
      description="Implemented change tickets from configured Jira projects, verified via Jira Service Management approval records or workflow status transitions before implementation, or retrospectively for labeled emergency changes."
      actions={<Link href={testRecordHref(JIRA_RULE_ID, "settings")} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="Change approval check parameters">
        <MetadataListItem label="Projects">
          <BreakAtSeparators value={listText(parameters.projectKeys, "projects")} />
        </MetadataListItem>
        <MetadataListItem label="Issue types">
          <BreakAtSeparators value={issueTypesText(parameters.issueTypes)} />
        </MetadataListItem>
        <MetadataListItem label="Approved statuses">
          <BreakAtSeparators value={listText(parameters.approvedStatuses, "statuses")} />
        </MetadataListItem>
        <MetadataListItem label="Implemented statuses">
          <BreakAtSeparators value={listText(parameters.implementedStatuses, "statuses")} />
        </MetadataListItem>
        <MetadataListItem label="Audit period">{daysText(parameters.lookbackDays)}</MetadataListItem>
      </Facts>

      {emergencyPolicy && (
        <Text color="secondary">{emergencyPolicy}</Text>
      )}

      {tickets.length > 0 ? (
        <TicketsTable tickets={tickets} kind="change" />
      ) : (
        <Text color="secondary">{changeEmptyReason(connection)}</Text>
      )}

      {assessment?.issueLinkingDisabled && (
        <Text color="secondary">
          Jira Issue Linking is disabled on this site, so linked pull requests could not be read.
        </Text>
      )}
    </Region>
  );
}

/**
 * Resolved test parameters and sampled Jira Cloud access-request tickets from the latest run.
 */
export function JiraAccessRequestsRegion({
  connection,
}: {
  connection: JiraConnection;
}) {
  const { accessRequestParameters: parameters, latestRun: run } = connection;
  const accessRun = run?.accessRequests ?? null;
  const assessment = accessRun && (run?.failure === null || accessRun.assessment.tickets.length > 0)
    ? accessRun.assessment
    : null;
  const tickets = assessment ? assessment.tickets : [];
  const meta = assessment
    && run?.failure === null
    && hasCompleteCollection(assessment)
    && assessment.sampledTickets > 0
    ? approvalSummary(assessment)
    : undefined;

  return (
    <Region
      title="Access requests"
      meta={meta}
      description="Granted access-request tickets from configured Jira projects, verified for independent approval via Jira Service Management approval records or workflow status transitions before access is granted."
      actions={<Link href={testRecordHref(JIRA_ACCESS_RULE_ID, "settings")} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="Access request approval check parameters">
        <MetadataListItem label="Projects">
          <BreakAtSeparators value={listText(parameters.projectKeys, "projects")} />
        </MetadataListItem>
        <MetadataListItem label="Issue types">
          <BreakAtSeparators value={issueTypesText(parameters.issueTypes)} />
        </MetadataListItem>
        <MetadataListItem label="Approved statuses">
          <BreakAtSeparators value={listText(parameters.approvedStatuses, "statuses")} />
        </MetadataListItem>
        <MetadataListItem label="Granted statuses">
          <BreakAtSeparators value={listText(parameters.grantedStatuses, "statuses")} />
        </MetadataListItem>
        <MetadataListItem label="Audit period">{daysText(parameters.lookbackDays)}</MetadataListItem>
      </Facts>

      {tickets.length > 0 ? (
        <TicketsTable tickets={tickets} kind="access" />
      ) : (
        <Text color="secondary">{accessEmptyReason(connection)}</Text>
      )}

      {assessment?.issueLinkingDisabled && (
        <Text color="secondary">
          Jira Issue Linking is disabled on this site, so linked pull requests could not be read.
        </Text>
      )}
    </Region>
  );
}
