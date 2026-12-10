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
import { overlappingJiraStatuses } from "./JiraNotice";
import {
  JIRA_RULE_ID,
  type JiraActor,
  type JiraApprovalRule,
  type JiraConnection,
  type JiraLinkedPullRequest,
  type JiraTicketResult,
} from "./transport";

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

function emptyReason(connection: JiraConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect Jira Cloud to sample change and access tickets."
      : "No run yet. Configure settings on Tests, then choose Run now to read sampled tickets from Jira Cloud.";
  }
  if (run.failure !== null) {
    return "The latest run could not read tickets from Jira Cloud, so no tickets were evaluated. Fix the connection issue above and run again.";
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
  return "No implemented tickets matched the configured projects, issue types, statuses, and audit period in the latest run. Confirm Browse projects access, issue security levels, and test settings, then run again.";
}

function TicketsTable({ tickets }: { tickets: readonly JiraTicketResult[] }) {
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
    if (!approver && !item.approvalAt) {
      return <Text color="secondary">None recorded</Text>;
    }
    return (
      <TightStack>
        {approver && <Text>{approver}</Text>}
        {item.approvalAt && <DateText value={item.approvalAt} withTime />}
      </TightStack>
    );
  };

  const implementedCell = (item: JiraTicketResult) => (
    item.implementedAt
      ? <DateText value={item.implementedAt} withTime />
      : <Text color="secondary">Not recorded</Text>
  );

  const standingCell = (item: JiraTicketResult) => (
    <LifecycleText kind="ticketing_approval" state={item.standing} />
  );

  const narrowColumns: TableColumn<JiraTicketResult>[] = [{
    key: "ticket",
    header: "Ticket",
    width: proportional(1),
    renderCell: (item) => {
      const requester = actorText(item.requester);
      const approver = actorText(item.approver);
      const safeLinks = item.linkedPullRequests.filter((pr) => isHttpsLink(pr.url));
      const approvalFact = approver && item.approvalAt
        ? <>Approved by {approver}, <DateText value={item.approvalAt} withTime /></>
        : approver
          ? `Approved by ${approver}`
          : item.approvalAt
            ? <>Approved <DateText value={item.approvalAt} withTime /></>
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
              item.implementedAt ? <>Implemented <DateText value={item.implementedAt} withTime /></> : null,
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
    { key: "implemented", header: "Implemented", width: proportional(1.0, { minWidth: 0 }), renderCell: implementedCell },
    { key: "standing", header: "Status", width: proportional(1.1, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Jira Cloud sampled tickets"
      data={tickets}
      idKey="key"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Resolved test parameters and sampled Jira Cloud change and access tickets from the latest run.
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
    ? `${assessment.approved} of ${assessment.sampledTickets} approved`
    : undefined;

  return (
    <Region
      title="Sampled tickets"
      meta={meta}
      description="Implemented change and access tickets from configured Jira projects, verified via Jira Service Management approval records or workflow status transitions before implementation."
      actions={<Link href={testRecordHref(JIRA_RULE_ID, "settings")} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="Approval check parameters">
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

      {tickets.length > 0 ? (
        <TicketsTable tickets={tickets} />
      ) : (
        <Text color="secondary">{emptyReason(connection)}</Text>
      )}

      {assessment?.issueLinkingDisabled && (
        <Text color="secondary">
          Jira Issue Linking is disabled on this site, so linked pull requests could not be read.
        </Text>
      )}
    </Region>
  );
}
