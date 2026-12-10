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
import { overlappingLinearStates } from "./LinearNotice";
import {
  LINEAR_RULE_ID,
  type LinearActor,
  type LinearConnection,
  type LinearLinkedPullRequest,
  type LinearTicketResult,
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

function emptyReason(connection: LinearConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect Linear to sample change and access issues."
      : "No run yet. Configure settings on Tests, then choose Run now to read sampled issues from Linear.";
  }
  if (run.failure !== null) {
    return "The latest run could not read issues from Linear, so no issues were evaluated. Fix the connection issue above and run again.";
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
    ? "No implemented issues matched the configured teams, labels, workflow states, and audit period in the latest run. Confirm the OAuth app has private-team access and check test settings, then run again."
    : "No implemented issues matched the configured teams, labels, workflow states, and audit period in the latest run. Confirm private-team membership and test settings, then run again.";
}

function TicketsTable({ tickets }: { tickets: readonly LinearTicketResult[] }) {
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

  const implementedCell = (item: LinearTicketResult) => (
    item.implementedAt
      ? <DateText value={item.implementedAt} withTime />
      : <Text color="secondary">Not recorded</Text>
  );

  const standingCell = (item: LinearTicketResult) => (
    <LifecycleText kind="ticketing_approval" state={item.standing} />
  );

  const narrowColumns: TableColumn<LinearTicketResult>[] = [{
    key: "ticket",
    header: "Issue",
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
            <MachineText><BreakAtSeparators value={item.identifier} /></MachineText>
            <Text weight="semibold">{item.title || item.identifier}</Text>
          </InlineRow>
          <InlineFacts
            items={[
              requester ? `Creator ${requester}` : "Creator missing",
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

  const columns: TableColumn<LinearTicketResult>[] = [
    { key: "ticket", header: "Issue", width: proportional(1.6, { minWidth: 0 }), renderCell: ticketCell },
    { key: "requester", header: "Creator", width: proportional(1.0, { minWidth: 0 }), renderCell: requesterCell },
    { key: "approval", header: "Approval", width: proportional(1.2, { minWidth: 0 }), renderCell: approvalCell },
    { key: "implemented", header: "Implemented", width: proportional(1.0, { minWidth: 0 }), renderCell: implementedCell },
    { key: "standing", header: "Status", width: proportional(1.1, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Linear sampled issues"
      data={tickets}
      idKey="issueId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Resolved test parameters and sampled Linear change and access issues from the latest run.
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
    ? `${assessment.approved} of ${assessment.sampledTickets} approved`
    : undefined;

  return (
    <Region
      title="Sampled tickets"
      meta={meta}
      description="Implemented change and access issues from configured Linear teams, verified for an independent approved workflow state transition before implementation."
      actions={<Link href={testRecordHref(LINEAR_RULE_ID, "settings")} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="Approval check parameters">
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

      {tickets.length > 0 ? (
        <TicketsTable tickets={tickets} />
      ) : (
        <Text color="secondary">{emptyReason(connection)}</Text>
      )}
    </Region>
  );
}
