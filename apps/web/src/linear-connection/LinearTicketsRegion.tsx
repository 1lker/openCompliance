import { useState } from "react";
import { Button } from "@astryxdesign/core/Button";
import { evidenceHref } from "../overview-workflow/workflowState";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekBand, PeekProperties, ResultCard } from "../ui/overlay/ResultCard";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import { DifferenceGroups } from "../connectors/DifferenceGroups";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Person } from "../ui/Person";
import { DateText } from "../ui/DateText";
import {
  ContentStack, DividerRow, DividerRows, Facts, InlineFacts, InlineRow, ItemLines, MachineText,
  Region, RegisterTable, TableRowButton, TightStack, TimelineEntry,
} from "../ui/layout";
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
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";

function approvalSummary(
  assessment: Pick<LinearAssessment, "approved" | "retrospectivelyApproved" | "sampledTickets">,
): string {
  const retrospective = assessment.retrospectivelyApproved ?? 0;
  const totalApproved = assessment.approved + retrospective;
  const base = connectorText("providers.common.ofApproved", { v0: connectorCount(totalApproved), v1: connectorCount(assessment.sampledTickets) });
  return retrospective > 0 ? connectorText("providers.common.retrospective", { v0: base, v1: retrospective }) : base;
}

function emergencyPolicyText(
  emergencyLabel: string | null,
  retrospectiveApprovalDays: number | null,
): string | null {
  if (emergencyLabel === null && retrospectiveApprovalDays === null) return null;
  if (emergencyLabel !== null && retrospectiveApprovalDays !== null) {
    return connectorText("providers.common.emergencyChangesLabeledMayBeApprovedWithinAfter", { v0: emergencyLabel, v1: daysText(retrospectiveApprovalDays) });
  }
  if (emergencyLabel !== null) {
    return connectorText("providers.common.emergencyChangeLabelIsSetSetARetrospective", { v0: emergencyLabel });
  }
  return connectorText("providers.common.retrospectiveApprovalWindowIsSetAnEmergencyChange", { v0: daysText(retrospectiveApprovalDays) });
}

function daysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2", { count: days, amount: connectorCount(days) });
}

function listText(values: readonly string[] | null, pluralLabel: string): string {
  if (values === null) return connectorText("providers.common.notSet");
  if (values.length === 0) return connectorText("providers.common.none");
  if (values.length <= 3) return values.join(", ");
  return `${values.length} ${pluralLabel}`;
}

function labelsText(values: readonly string[] | null): string {
  if (values === null) return connectorText("providers.common.notSet");
  if (values.length === 0) return connectorText("providers.linear.allIssues");
  if (values.length <= 2) return values.join(", ");
  return connectorText("providers.linear.labels", { v0: connectorCount(values.length) });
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
  return connectorText("providers.common.pullRequest", { v0: index + 1 });
}

function LinkedPullRequests({ links }: { links: readonly LinearLinkedPullRequest[] }) {
  const safe = links.filter((pr) => isHttpsLink(pr.url));
  if (safe.length === 0) return null;
  return (
    <InlineRow>
      {safe.map((pr, index) => (
        <TextLink key={pr.url} href={pr.url} isExternalLink>
          {pullRequestLabel(pr, index)}
        </TextLink>
      ))}
    </InlineRow>
  );
}

function changeEmptyReason(connection: LinearConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.linear.noRunYetReconnectLinearToSampleChange")
      : connectorText("providers.linear.noRunYetConfigureSettingsOnTestsThen3");
  }
  if (run.failure !== null) {
    return connectorText("providers.linear.theLatestRunCouldNotReadChangeIssues");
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
      ? connectorText("providers.linear.approvedAndImplementedWorkflowStatesOverlapMakeThem", { v0: overlapping.join(", ") })
      : connectorText("providers.linear.approvedAndImplementedWorkflowStatesOverlappedDuringThe2");
  }
  if (hasUnset && hasOverlap) {
    return overlapping.length > 0
      ? connectorText("providers.linear.setTheMissingLinearTestSettingsAndMake", { v0: overlapping.join(", ") })
      : connectorText("providers.linear.setTheMissingLinearTestSettingsAndConfirm");
  }
  if (hasUnset) {
    const missing = run.assessment.missingParameters;
    const emergencyOnly = missing.length > 0
      && missing.every((param) => param === "emergency_label" || param === "retrospective_approval_days");
    if (emergencyOnly) {
      return connectorText("providers.common.setBothTheEmergencyChangeLabelAndRetrospective2");
    }
    return connectorText("providers.linear.setLinearTeamKeysIssueLabelsApprovedWorkflow");
  }
  if (connection.scopes.some((scope) => scope.granted === false) || run.assessment.coverageReasons.includes("missing_permission")) {
    return connection.authMode === "oauth_app"
      ? connectorText("providers.linear.linearRefusedReadAccessOrHidAConfigured")
      : connectorText("providers.linear.linearRefusedReadAccessOrHidAConfigured2");
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return connectorText("providers.linear.linearRateLimitedTheIssueListingBeforeIssues");
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return connectorText("providers.linear.theLinearIssueListingEndedEarlyDueTo");
  }
  if (connection.health === "revoked") {
    return connection.authMode === "oauth_app"
      ? connectorText("providers.linear.linearRefusedTheOAuthAppCredentialsAskThe")
      : connectorText("providers.linear.linearRefusedTheOAuthCredentialsAskTheServer");
  }
  if (run.assessment.coverage !== "complete") {
    return connectorText("providers.linear.theLatestRunDidNotReadLinearIssues");
  }
  return connection.authMode === "oauth_app"
    ? connectorText("providers.linear.noImplementedChangeIssuesMatchedTheConfiguredTeams")
    : connectorText("providers.linear.noImplementedChangeIssuesMatchedTheConfiguredTeams2");
}

function accessEmptyReason(connection: LinearConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.linear.noRunYetReconnectLinearToSampleAccess")
      : connectorText("providers.linear.noRunYetConfigureSettingsOnTestsThen4");
  }
  if (!run.accessRequests) {
    return connectorText("providers.common.theLatestRunPredatesSeparateAccessRequestChecks");
  }
  if (run.failure !== null) {
    return connectorText("providers.linear.theLatestRunCouldNotReadAccessRequest2");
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
      ? connectorText("providers.linear.approvedAndAccessGrantedWorkflowStatesOverlapMake", { v0: overlapping.join(", ") })
      : connectorText("providers.linear.approvedAndAccessGrantedWorkflowStatesOverlappedDuring2");
  }
  if (hasUnset && hasOverlap) {
    return overlapping.length > 0
      ? connectorText("providers.linear.setTheMissingLinearAccessRequestTestSettings", { v0: overlapping.join(", ") })
      : connectorText("providers.linear.setTheMissingLinearAccessRequestTestSettings2");
  }
  if (hasUnset) {
    return connectorText("providers.linear.setLinearAccessRequestTeamKeysIssueLabels");
  }
  if (connection.scopes.some((scope) => scope.granted === false) || assessment.coverageReasons.includes("missing_permission")) {
    return connection.authMode === "oauth_app"
      ? connectorText("providers.linear.linearRefusedReadAccessOrHidAConfigured3")
      : connectorText("providers.linear.linearRefusedReadAccessOrHidAConfigured4");
  }
  if (assessment.coverageReasons.includes("rate_limit")) {
    return connectorText("providers.linear.linearRateLimitedTheIssueListingBeforeAccess");
  }
  if (assessment.coverageReasons.includes("pagination_gap")) {
    return connectorText("providers.linear.theLinearIssueListingEndedEarlyDueTo");
  }
  if (connection.health === "revoked") {
    return connection.authMode === "oauth_app"
      ? connectorText("providers.linear.linearRefusedTheOAuthAppCredentialsAskThe")
      : connectorText("providers.linear.linearRefusedTheOAuthCredentialsAskTheServer");
  }
  if (assessment.coverage !== "complete") {
    return connectorText("providers.linear.theLatestRunDidNotReadLinearAccess");
  }
  return connection.authMode === "oauth_app"
    ? connectorText("providers.linear.noGrantedAccessRequestIssuesMatchedTheConfigured")
    : connectorText("providers.linear.noGrantedAccessRequestIssuesMatchedTheConfigured2");
}

type TicketTableKind = "change" | "access";

const ticketOutcome = {
  approved: "passed",
  retrospectively_approved: "passed",
  self_approved: "failed",
  unapproved: "failed",
  approved_after_implementation: "failed",
  approved_after_grant: "failed",
  emergency_approval_pending: "insufficient_evidence",
  unreadable_history: "insufficient_evidence",
  missing_requester: "insufficient_evidence",
  approver_identity_missing: "insufficient_evidence",
  setting_not_set: "insufficient_evidence",
} as const satisfies Record<LinearTicketResult["standing"], CheckResult>;

function TicketsTable({ tickets, kind, checkId }: {
  tickets: readonly LinearTicketResult[];
  kind: TicketTableKind;
  checkId?: string | null;
}) {
  const [selectedId, select] = useState<string | null>(null);
  const selected = selectedId ? tickets.find((item) => item.issueId === selectedId) : undefined;
  const { t } = useTranslation("evidence-connectors");
  const isAccess = kind === "access";
  const completionLabel = isAccess ? t("providers.common.granted") : t("providers.common.implemented");

  // Let a long external name wrap at word boundaries without displacing the other columns.
  const person = (actor: LinearActor) => {
    const displayName = actor.name?.trim() ?? "";
    return (
      <Person
        person={{ id: actor.id, displayName }}
        nameContent={displayName ? <BreakAtSeparators value={displayName} /> : undefined}
      />
    );
  };

  const hasHistory = (item: LinearTicketResult) =>
    !isAccess && Boolean(item.approvalAssignment || item.implementationAssignment);

  const assignment = (snapshot: LinearTicketResult["approvalAssignment"]) => {
    if (isAccess || !snapshot) return null;
    return snapshot.assignee ? person(snapshot.assignee) : t("providers.linear.unassigned");
  };

  // Compare the stored identities, never the display names or the current owner.
  const finding = (item: LinearTicketResult) => {
    const id = item.approver?.id.trim();
    if (isAccess || item.standing !== "self_approved" || !id) return null;
    if (item.approvalAssignment?.assignee?.id.trim() === id) {
      return t("providers.linear.approverOwnedAtApproval");
    }
    if (item.implementationAssignment?.assignee?.id.trim() === id) {
      return t("providers.linear.approverOwnedAtImplementation");
    }
    return null;
  };

  const issueHeading = (item: LinearTicketResult) => (
    <InlineRow as="span">
      <MachineText><BreakAtSeparators value={item.identifier} /></MachineText>
      <Text weight="semibold">{item.title || item.identifier}</Text>
    </InlineRow>
  );

  const issueTitle = (item: LinearTicketResult) => isAccess ? issueHeading(item) : (
    <TableRowButton
      label={item.title || item.identifier}
      aria-label={item.title ? `${item.identifier} ${item.title}` : item.identifier}
      onClick={() => select(item.issueId)}
    >
      {issueHeading(item)}
    </TableRowButton>
  );

  const issueSummary = (item: LinearTicketResult) => (
    <ItemLines
      lead={issueTitle(item)}
      supporting={<InlineFacts items={[item.teamKey, item.currentState, item.labels.length > 0 ? item.labels.join(", ") : null]} />}
      body={finding(item)}
    />
  );

  // Keep the title trigger mounted when opening the peek makes the register stack.
  const ticketCell = (item: LinearTicketResult) => (
    <ContentStack>
      {issueSummary(item)}
      <LinkedPullRequests links={item.linkedPullRequests} />
    </ContentStack>
  );

  // Preserve the current assignment and creator fallback even when the approval predates a transfer.
  const assigneeOf = (item: LinearTicketResult) => (isAccess ? null : actorText(item.assignee ?? null));

  const requesterCell = (item: LinearTicketResult) => {
    const assignee = assigneeOf(item);
    if (assignee && item.assignee) return hasHistory(item) ? person(item.assignee) : <Text>{assignee}</Text>;
    const name = actorText(item.requester);
    if (!isAccess && name) return <Text color="secondary">{t("providers.linear.creator", { v0: name })}</Text>;
    return name ? <Text>{name}</Text> : <Text color="secondary">{t("providers.common.missing")}</Text>;
  };

  const deadline = (item: LinearTicketResult) => {
    if (isAccess || !item.retrospectiveDeadline || item.standing === "retrospectively_approved") return null;
    const label = item.standing === "emergency_approval_pending" ? t("providers.common.due") : t("providers.common.deadline");
    return <>{label} <DateText value={item.retrospectiveDeadline} withTime /></>;
  };

  const approvalFacts = (item: LinearTicketResult) => [
    {
      label: t("providers.common.approvedBy"),
      value: item.approver ? person(item.approver) : null,
    },
    {
      label: t("providers.linear.assigneeAtApproval"),
      value: assignment(item.approvalAssignment),
    },
  ];

  const implementationFact = (item: LinearTicketResult) => ({
    label: t("providers.linear.assigneeAtImplementation"),
    value: assignment(item.implementationAssignment),
  });

  const approvalCell = (item: LinearTicketResult) => {
    const approver = actorText(item.approver);
    const date = item.approvalAt && <DateText value={item.approvalAt} withTime />;
    const due = deadline(item);
    const missing = !date && !approver && <Text color="secondary">{t("providers.common.noneRecorded")}</Text>;
    if (!hasHistory(item)) {
      return (
        <TightStack>
          {approver && <Text>{approver}</Text>}
          {date}
          {missing}
          {due && <Text type="supporting" color="secondary">{due}</Text>}
        </TightStack>
      );
    }
    return (
      <ContentStack>
        {date}
        {missing}
        <Facts placement="stack" items={approvalFacts(item)} />
        {due && <Text type="supporting" color="secondary">{due}</Text>}
      </ContentStack>
    );
  };

  const completionCell = (item: LinearTicketResult) => {
    if (!item.implementedAt) return <Text color="secondary">{t("providers.common.notRecorded")}</Text>;
    const date = <DateText value={item.implementedAt} withTime />;
    if (isAccess || !item.implementationAssignment) return date;
    return (
      <ContentStack>
        {date}
        <Facts placement="stack" items={[implementationFact(item)]} />
      </ContentStack>
    );
  };

  const emergency = (item: LinearTicketResult) =>
    !isAccess && item.standing !== "approved" ? item.emergencyLabelMatched : null;

  const groupKey = (item: LinearTicketResult) => JSON.stringify([item.standing, emergency(item)]);

  const ticketFacts = (item: LinearTicketResult) => {
    const current = item.assignee ?? item.requester;
    return [
      {
        label: item.assignee ? t("providers.linear.assignee") : t("providers.linear.creator2"),
        value: current ? person(current) : t("providers.linear.creatorMissing"),
      },
      {
        label: t("providers.common.approved"),
        value: item.approvalAt && <DateText value={item.approvalAt} withTime />,
      },
      ...approvalFacts(item),
      {
        label: completionLabel,
        value: item.implementedAt && <DateText value={item.implementedAt} withTime />,
      },
      implementationFact(item),
    ].filter(({ value }) => value != null);
  };

  const preview = (item: LinearTicketResult) => {
    const group = tickets.filter((other) => groupKey(other) === groupKey(item));
    const index = group.findIndex((other) => other.issueId === item.issueId);
    const previous = group[index - 1];
    const next = group[index + 1];
    const history = item.transitions.filter((event) => event.toState && event.toState !== event.fromState);
    const due = deadline(item);
    return (
      <PeekPanel
        isOpen
        title={item.title || item.identifier}
        mark={{ kind: "connector", id: "linear" }}
        subtitle={<InlineFacts items={[item.identifier, item.teamKey, item.currentState, item.labels.join(", ")]} />}
        status={<LifecycleText kind="ticketing_approval" state={item.standing}
          detail={emergency(item) ? t("providers.common.emergency", { v0: item.emergencyLabelMatched }) : undefined} />}
        onClose={() => select(null)}
        hasNavigation={group.length > 1}
        onPrevious={previous && (() => select(previous.issueId))}
        onNext={next && (() => select(next.issueId))}
        focusKey={item.issueId}
        wholeTimes
      >
        <ResultCard
          result={ticketOutcome[item.standing]}
          sentence={item.standing === "unreadable_history"
            ? t("providers.linear.historyGap")
            : finding(item) ?? undefined}
          limitation={due}
          remaining={0}
          actions={checkId && <Button variant="primary" label={t("providers.common.openCheck")} href={evidenceHref(checkId)} />}
        />
        <PeekProperties label={item.identifier} rows={ticketFacts(item)} />
        {history.length > 0 && (
          <PeekBand title={t("evidence.history")}>
            <DividerRows as="ol">
              {history.map((event, index) => (
                <DividerRow key={index}>
                  <TimelineEntry
                    title={event.fromState ? `${event.fromState} → ${event.toState}` : event.toState}
                    meta={[event.actor && actorText(event.actor), <DateText value={event.createdAt} withTime />]}
                  />
                </DividerRow>
              ))}
            </DividerRows>
          </PeekBand>
        )}
        {item.linkedPullRequests.some((pr) => isHttpsLink(pr.url)) && (
          <PeekBand title={t("providers.github.pullRequests")}>
            <LinkedPullRequests links={item.linkedPullRequests} />
          </PeekBand>
        )}
      </PeekPanel>
    );
  };

  const narrowColumns: TableColumn<LinearTicketResult>[] = [{
    key: "ticket",
    header: t("providers.linear.issue"),
    width: proportional(1),
    renderCell: (item) => {
      const deadlineFact = deadline(item);
      if (!hasHistory(item)) {
        const requester = actorText(item.requester);
        const approver = actorText(item.approver);
        const approvalFact = approver && item.approvalAt
          ? <>{t("providers.common.approvedBy")} {approver}, <DateText value={item.approvalAt} withTime /></>
          : approver
            ? t("providers.common.approvedBy2", { v0: approver })
            : item.approvalAt
              ? <>{t("providers.common.approved")} <DateText value={item.approvalAt} withTime /></>
              : null;
        const assignee = assigneeOf(item);
        const owner = assignee
          ? t("providers.linear.assigneeNamed", { v0: assignee })
          : requester ? t("providers.linear.creator", { v0: requester }) : t("providers.linear.creatorMissing");
        return (
          <ContentStack>
            <ItemLines
              lead={issueTitle(item)}
              supporting={<InlineFacts items={[
                owner,
                approvalFact,
                deadlineFact,
                item.implementedAt ? <>{completionLabel} <DateText value={item.implementedAt} withTime /></> : null,
              ]} />}
            />
            <LinkedPullRequests links={item.linkedPullRequests} />
          </ContentStack>
        );
      }
      return (
        <ContentStack>
          {issueSummary(item)}
          <Facts placement="stack" items={ticketFacts(item)} />
          {deadlineFact && <Text>{deadlineFact}</Text>}
          <LinkedPullRequests links={item.linkedPullRequests} />
        </ContentStack>
      );
    },
  }];

  const hasAssignmentHistory = tickets.some(hasHistory);
  // Both transition columns need room for an avatar and an unbroken family name.
  const eventWidth = hasAssignmentHistory ? 1.5 : 1.15;
  const columns: TableColumn<LinearTicketResult>[] = [
    { key: "ticket", header: t("providers.linear.issue"), width: proportional(hasAssignmentHistory ? 1.15 : 1.5, { minWidth: 0 }), renderCell: ticketCell },
    { key: "requester", header: isAccess ? t("providers.linear.creator2") : t("providers.linear.assignee"), width: proportional(0.85, { minWidth: 0 }), renderCell: requesterCell },
    { key: "approval", header: t("providers.common.approval"), width: proportional(eventWidth, { minWidth: 0 }), renderCell: approvalCell },
    { key: "implemented", header: completionLabel, width: proportional(hasAssignmentHistory ? eventWidth : 0.9, { minWidth: 0 }), renderCell: completionCell },
  ];

  return (
    <>
      <DifferenceGroups name={isAccess ? t("providers.linear.linearSampledAccessRequests") : t("providers.linear.linearSampledChangeIssues")}
        rows={tickets}
        groupKey={groupKey}
        label={(item) => (
          <LifecycleText
            kind="ticketing_approval"
            state={item.standing}
            detail={emergency(item) ? t("providers.common.emergency", { v0: item.emergencyLabelMatched }) : undefined}
          />
        )}
      >
        {(group, labelledBy) => (
          <RegisterTable
            kind="log"
            aria-labelledby={labelledBy}
            data={group}
            plugins={selected ? {
              preview: {
                rowModel: "flat",
                transformBodyRow(props, item) {
                  return item.issueId === selected.issueId
                    ? { ...props, htmlProps: { ...props.htmlProps, "aria-current": true, tabIndex: -1 } }
                    : props;
                },
              },
            } : undefined}
            idKey="issueId"
            verticalAlign={hasAssignmentHistory ? "top" : "middle"}
            columns={columns}
            narrowColumns={narrowColumns}
          />
        )}
      </DifferenceGroups>
      <OverlayPresence value={selected}>{preview}</OverlayPresence>
    </>
  );
}

/**
 * Resolved test parameters and sampled Linear change issues from the latest run.
 */
export default function LinearTicketsRegion({
  connection,
  settingsNamed = false,
}: {
  connection: LinearConnection;
  /** The page's notice names this test's unset or overlapping settings: the region does not repeat them. */
  settingsNamed?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  // A setting the notice already names as missing is left out here, not said again.
  const unset = (key: string) => settingsNamed && (assessment?.missingParameters.includes(key) ?? false);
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
      title={t("providers.common.changeTickets")}
      meta={meta}
      description={t("providers.linear.implementedChangeIssuesFromConfiguredLinearTeams")}
      actions={<ActionLink href={testRecordHref(LINEAR_RULE_ID, "settings")} label={t("providers.common.testSettings2")} />}
    >
      <Facts placement="page" aria-label={t("providers.common.changeApprovalCheckParameters")}>
        <MetadataListItem label={t("providers.common.teams")}>
          {unset("team_keys") ? null : <BreakAtSeparators value={listText(parameters.teamKeys, "teams")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.linear.issueLabels")}>
          {unset("ticket_labels") ? null : <BreakAtSeparators value={labelsText(parameters.ticketLabels)} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.linear.approvedStates")}>
          {unset("approved_states") ? null : <BreakAtSeparators value={listText(parameters.approvedStates, "states")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.linear.implementedStates")}>
          {unset("implemented_states") ? null : <BreakAtSeparators value={listText(parameters.implementedStates, "states")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.auditPeriod")}>{unset("lookback_days") ? null : daysText(parameters.lookbackDays)}</MetadataListItem>
      </Facts>

      {emergencyPolicy && (
        <Text color="secondary">{emergencyPolicy}</Text>
      )}

      {tickets.length > 0 ? (
        <TicketsTable tickets={tickets} kind="change" checkId={run?.checkId} />
      ) : settingsNamed ? null : (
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
  settingsNamed = false,
}: {
  connection: LinearConnection;
  /** The page's notice names this test's unset or overlapping settings: the region does not repeat them. */
  settingsNamed?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  // A setting the notice already names as missing is left out here, not said again.
  const unset = (key: string) => settingsNamed && (assessment?.missingParameters.includes(key) ?? false);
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
      title={t("providers.common.accessRequests")}
      meta={meta}
      description={t("providers.linear.grantedAccessRequestsFromConfiguredLinearTeams")}
      actions={<ActionLink href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")} label={t("providers.common.testSettings2")} />}
    >
      <Facts placement="page" aria-label={t("providers.common.accessRequestApprovalCheckParameters")}>
        <MetadataListItem label={t("providers.common.teams")}>
          {unset("team_keys") ? null : <BreakAtSeparators value={listText(parameters.teamKeys, "teams")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.linear.issueLabels")}>
          {unset("ticket_labels") ? null : <BreakAtSeparators value={labelsText(parameters.ticketLabels)} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.linear.approvedStates")}>
          {unset("approved_states") ? null : <BreakAtSeparators value={listText(parameters.approvedStates, "states")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.linear.grantedStates")}>
          {unset("granted_states") ? null : <BreakAtSeparators value={listText(parameters.grantedStates, "states")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.auditPeriod")}>{unset("lookback_days") ? null : daysText(parameters.lookbackDays)}</MetadataListItem>
      </Facts>

      {tickets.length > 0 ? (
        <TicketsTable tickets={tickets} kind="access" />
      ) : settingsNamed ? null : (
        <Text color="secondary">{accessEmptyReason(connection)}</Text>
      )}
    </Region>
  );
}
