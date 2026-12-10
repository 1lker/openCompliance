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
import { overlappingLinearAccessStates, overlappingLinearStates } from "./LinearNotice";
import {
  LINEAR_ACCESS_RULE_ID,
  LINEAR_RULE_ID,
  type LinearActor,
  type LinearAssessment,
  type LinearConnection,
  type LinearLinkedPullRequest,
  type LinearTicketResult,
} from "./transport";

/** Human-readable issue approval summary shared by Tests rows and issue regions. */
export function approvalSummary(
  assessment: Pick<LinearAssessment, "approved" | "retrospectivelyApproved" | "sampledTickets">,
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

function labelsText(values: readonly string[] | null): string {
  if (values === null) return "Not set";
  if (values.length === 0) return "All issues";
  if (values.length <= 2) return values.join(", ");
  return `${values.length} labels`;
}

function actorText(actor: LinearActor | null): string | null {
  if (!actor) return null;
  const name = actor.name?.trim();
  if (name) return name;
  return actor.id.trim() || null;
}

function pullRequestLabel(pr: LinearLinkedPullRequest, index: number): string {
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

function LinkedPullRequests({ links }: { links: readonly LinearLinkedPullRequest[] }) {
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

function changeEmptyReason(connection: LinearConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect Linear to sample change issues."
      : "No run yet. Configure settings on Tests, then choose Run now to read sampled change issues from Linear.";
  }
  if (run.failure !== null) {
    return "The latest run could not read change issues from Linear, so no issues were evaluated. Fix the connection issue above and run again.";
  }
  const overlapping = overlappingLinearStates(connection.parameters);
  const hasUnset = run.assessment.missingParameters.length > 0
    || run.assessment.coverageReasons.includes("setting_not_set");
  const hasOverlap = run.assessment.coverageReasons.includes("overlapping_settings");
  const legacyOverlapOnly = !hasOverlap
    && run.assessment.coverageReasons.includes("setting_not_set")
    && run.assessment.missingParameters.length === 0
    && overlapping.length > 0;
  if ((hasOverlap && !hasUnset) || legacyOverlapOnly) {
    return overlapping.length > 0
      ? `Approved and implemented workflow states overlap (${overlapping.join(", ")}). Make them disjoint on the test's Settings page, then run again.`
      : "Approved and implemented workflow states overlapped during the latest run. Confirm they are disjoint on the test's Settings page, then run again.";
  }
  if (hasUnset && hasOverlap) {
    return overlapping.length > 0
      ? `Set the missing Linear test settings and make approved and implemented workflow states disjoint (${overlapping.join(", ")}) on the test's Settings page, then run again.`
      : "Set the missing Linear test settings and confirm approved and implemented workflow states are disjoint on the test's Settings page, then run again.";
  }
  if (hasUnset) {
    const missing = run.assessment.missingParameters;
    const emergencyOnly = missing.length > 0
      && missing.every((param) => param === "emergency_label" || param === "retrospective_approval_days");
    if (emergencyOnly) {
      return "Set both the emergency change label and retrospective approval window (or clear both) on the test's Settings page, then run again.";
    }
    return "Set Linear team keys, issue labels, approved workflow states, implemented workflow states, and the audit period on the test's Settings page, then run again.";
  }
  if (connection.scopes.some((scope) => scope.granted === false) || run.assessment.coverageReasons.includes("missing_permission")) {
    return connection.authMode === "oauth_app"
      ? "Linear refused read access or hid a configured private team, so no issues were evaluated. Check the OAuth app's read scope and private-team access on its app details page, then run again."
      : "Linear refused read access or hid a configured private team, so no issues were evaluated. Check token scope and team membership, then run again.";
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return "Linear rate-limited the issue listing before issues could be evaluated. Run again later.";
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return "The Linear issue listing ended early due to a pagination gap. Run again to verify the full sample.";
  }
  if (connection.health === "revoked") {
    return connection.authMode === "oauth_app"
      ? "Linear refused the OAuth app credentials. Check the client ID and replace the server client secret file, then run again."
      : "Linear refused the OAuth token. Replace the server token file and run again.";
  }
  if (run.assessment.coverage !== "complete") {
    return "The latest run did not read Linear issues in full. Run again or inspect the latest check for details.";
  }
  return connection.authMode === "oauth_app"
    ? "No implemented change issues matched the configured teams, labels, workflow states, and audit period in the latest run. Confirm the OAuth app has private-team access and check test settings, then run again."
    : "No implemented change issues matched the configured teams, labels, workflow states, and audit period in the latest run. Confirm private-team membership and test settings, then run again.";
}

function accessEmptyReason(connection: LinearConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect Linear to sample access-request issues."
      : "No run yet. Configure settings on Tests, then choose Run now to read sampled access-request issues from Linear.";
  }
  if (!run.accessRequests) {
    return "The latest run predates separate access-request checks. Configure access-request test settings and choose Run again to evaluate access requests.";
  }
  if (run.failure !== null) {
    return "The latest run could not read access-request issues from Linear, so no issues were evaluated. Fix the connection issue above and run again.";
  }
  const { assessment } = run.accessRequests;
  const overlapping = overlappingLinearAccessStates(connection.accessRequestParameters);
  const hasUnset = assessment.missingParameters.length > 0
    || assessment.coverageReasons.includes("setting_not_set");
  const hasOverlap = assessment.coverageReasons.includes("overlapping_settings");
  const legacyOverlapOnly = !hasOverlap
    && assessment.coverageReasons.includes("setting_not_set")
    && assessment.missingParameters.length === 0
    && overlapping.length > 0;
  if ((hasOverlap && !hasUnset) || legacyOverlapOnly) {
    return overlapping.length > 0
      ? `Approved and access granted workflow states overlap (${overlapping.join(", ")}). Make them disjoint on the access-request test's Settings page, then run again.`
      : "Approved and access granted workflow states overlapped during the latest run. Confirm they are disjoint on the access-request test's Settings page, then run again.";
  }
  if (hasUnset && hasOverlap) {
    return overlapping.length > 0
      ? `Set the missing Linear access-request test settings and make approved and access granted workflow states disjoint (${overlapping.join(", ")}) on the access-request test's Settings page, then run again.`
      : "Set the missing Linear access-request test settings and confirm approved and access granted workflow states are disjoint on the access-request test's Settings page, then run again.";
  }
  if (hasUnset) {
    return "Set Linear access request team keys, issue labels, approved workflow states, access granted workflow states, and the audit period on the access-request test's Settings page, then run again.";
  }
  if (connection.scopes.some((scope) => scope.granted === false) || assessment.coverageReasons.includes("missing_permission")) {
    return connection.authMode === "oauth_app"
      ? "Linear refused read access or hid a configured private team, so no access-request issues were evaluated. Check the OAuth app's read scope and private-team access on its app details page, then run again."
      : "Linear refused read access or hid a configured private team, so no access-request issues were evaluated. Check token scope and team membership, then run again.";
  }
  if (assessment.coverageReasons.includes("rate_limit")) {
    return "Linear rate-limited the issue listing before access-request issues could be evaluated. Run again later.";
  }
  if (assessment.coverageReasons.includes("pagination_gap")) {
    return "The Linear issue listing ended early due to a pagination gap. Run again to verify the full sample.";
  }
  if (connection.health === "revoked") {
    return connection.authMode === "oauth_app"
      ? "Linear refused the OAuth app credentials. Check the client ID and replace the server client secret file, then run again."
      : "Linear refused the OAuth token. Replace the server token file and run again.";
  }
  if (assessment.coverage !== "complete") {
    return "The latest run did not read Linear access-request issues in full. Run again or inspect the latest check for details.";
  }
  return connection.authMode === "oauth_app"
    ? "No granted access-request issues matched the configured teams, labels, workflow states, and audit period in the latest run. Confirm the OAuth app has private-team access and check test settings, then run again."
    : "No granted access-request issues matched the configured teams, labels, workflow states, and audit period in the latest run. Confirm private-team membership and test settings, then run again.";
}

type TicketTableKind = "change" | "access";

function TicketsTable({ tickets, kind }: { tickets: readonly LinearTicketResult[]; kind: TicketTableKind }) {
  const isAccess = kind === "access";
  const completionLabel = isAccess ? "Granted" : "Implemented";

  const ticketCell = (item: LinearTicketResult) => (
    <TightStack>
      <InlineRow>
        <MachineText><BreakAtSeparators value={item.identifier} /></MachineText>
        <Text weight="semibold">{item.title || item.identifier}</Text>
      </InlineRow>
      <InlineFacts items={[item.teamKey, item.currentState, item.labels.length > 0 ? item.labels.join(", ") : null]} />
      <LinkedPullRequests links={item.linkedPullRequests} />
    </TightStack>
  );

  const requesterCell = (item: LinearTicketResult) => {
    const name = actorText(item.requester);
    return name ? <Text>{name}</Text> : <Text color="secondary">Missing</Text>;
  };

  const approvalCell = (item: LinearTicketResult) => {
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

  const completionCell = (item: LinearTicketResult) => (
    item.implementedAt
      ? <DateText value={item.implementedAt} withTime />
      : <Text color="secondary">Not recorded</Text>
  );

  const standingCell = (item: LinearTicketResult) => (
    <LifecycleText
      kind="ticketing_approval"
      state={item.standing}
      detail={!isAccess && item.emergencyLabelMatched && item.standing !== "approved"
        ? `Emergency: ${item.emergencyLabelMatched}`
        : undefined}
    />
  );

  const narrowColumns: TableColumn<LinearTicketResult>[] = [{
    key: "ticket",
    header: "Issue",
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
            <MachineText><BreakAtSeparators value={item.identifier} /></MachineText>
            <Text weight="semibold">{item.title || item.identifier}</Text>
          </InlineRow>
          <InlineFacts
            items={[
              requester ? `Creator ${requester}` : "Creator missing",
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

  const columns: TableColumn<LinearTicketResult>[] = [
    { key: "ticket", header: "Issue", width: proportional(1.6, { minWidth: 0 }), renderCell: ticketCell },
    { key: "requester", header: "Creator", width: proportional(1.0, { minWidth: 0 }), renderCell: requesterCell },
    { key: "approval", header: "Approval", width: proportional(1.2, { minWidth: 0 }), renderCell: approvalCell },
    { key: "implemented", header: completionLabel, width: proportional(1.0, { minWidth: 0 }), renderCell: completionCell },
    { key: "standing", header: "Status", width: proportional(1.1, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={isAccess ? "Linear sampled access requests" : "Linear sampled change issues"}
      data={tickets}
      idKey="issueId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Resolved test parameters and sampled Linear change issues from the latest run.
 */
export default function LinearTicketsRegion({
  connection,
}: {
  connection: LinearConnection;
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
      description="Implemented change issues from configured Linear teams, verified for an independent approved workflow state transition before implementation, or retrospectively for labeled emergency changes."
      actions={<Link href={testRecordHref(LINEAR_RULE_ID, "settings")} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="Change approval check parameters">
        <MetadataListItem label="Teams">
          <BreakAtSeparators value={listText(parameters.teamKeys, "teams")} />
        </MetadataListItem>
        <MetadataListItem label="Issue labels">
          <BreakAtSeparators value={labelsText(parameters.ticketLabels)} />
        </MetadataListItem>
        <MetadataListItem label="Approved states">
          <BreakAtSeparators value={listText(parameters.approvedStates, "states")} />
        </MetadataListItem>
        <MetadataListItem label="Implemented states">
          <BreakAtSeparators value={listText(parameters.implementedStates, "states")} />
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
    </Region>
  );
}

/**
 * Resolved test parameters and sampled Linear access-request issues from the latest run.
 */
export function LinearAccessRequestsRegion({
  connection,
}: {
  connection: LinearConnection;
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
      description="Granted access-request issues from configured Linear teams, verified for an independent approved workflow state transition before access is granted."
      actions={<Link href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="Access request approval check parameters">
        <MetadataListItem label="Teams">
          <BreakAtSeparators value={listText(parameters.teamKeys, "teams")} />
        </MetadataListItem>
        <MetadataListItem label="Issue labels">
          <BreakAtSeparators value={labelsText(parameters.ticketLabels)} />
        </MetadataListItem>
        <MetadataListItem label="Approved states">
          <BreakAtSeparators value={listText(parameters.approvedStates, "states")} />
        </MetadataListItem>
        <MetadataListItem label="Granted states">
          <BreakAtSeparators value={listText(parameters.grantedStates, "states")} />
        </MetadataListItem>
        <MetadataListItem label="Audit period">{daysText(parameters.lookbackDays)}</MetadataListItem>
      </Facts>

      {tickets.length > 0 ? (
        <TicketsTable tickets={tickets} kind="access" />
      ) : (
        <Text color="secondary">{accessEmptyReason(connection)}</Text>
      )}
    </Region>
  );
}
