import { DifferenceGroups } from "../connectors/DifferenceGroups";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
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
import { ACCESS_PARAMETER_LABELS, missingParameterNames, overlappingJiraAccessStatuses, overlappingJiraStatuses, PARAMETER_LABELS } from "./JiraNotice";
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
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";

function approvalSummary(
  assessment: Pick<JiraAssessment, "approved" | "retrospectivelyApproved" | "sampledTickets">,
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

function issueTypesText(values: readonly string[] | null): string {
  if (values === null) return connectorText("providers.common.notSet");
  if (values.length === 0) return connectorText("providers.jira.allIssueTypes");
  if (values.length <= 2) return values.join(", ");
  return connectorText("providers.jira.issueTypes", { v0: connectorCount(values.length) });
}

function approvalRuleLabel(rule: JiraApprovalRule | null): string | null {
  if (rule === "jsm_approval_record") return connectorText("providers.jira.jsmApproval");
  if (rule === "workflow_status_transition") return connectorText("providers.jira.workflowTransition");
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
  return connectorText("providers.common.pullRequest", { v0: index + 1 });
}

function LinkedPullRequests({ links }: { links: readonly JiraLinkedPullRequest[] }) {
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

function changeEmptyReason(connection: JiraConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.jira.noRunYetReconnectJiraCloudToSample")
      : connectorText("providers.jira.noRunYetConfigureSettingsOnTestsThen");
  }
  if (run.failure !== null) {
    return connectorText("providers.jira.theLatestRunCouldNotReadChangeTickets");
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
      ? connectorText("providers.jira.approvedAndImplementedStatusesOverlapMakeThemDisjoint", { v0: overlapping.join(", ") })
      : connectorText("providers.jira.approvedAndImplementedStatusesOverlappedDuringTheLatest2");
  }
  if (hasUnset && hasOverlap) {
    return overlapping.length > 0
      ? connectorText("providers.jira.setTheMissingJiraTestSettingsAndMake", { v0: overlapping.join(", ") })
      : connectorText("providers.jira.setTheMissingJiraTestSettingsAndConfirm");
  }
  if (hasUnset) {
    const missing = run.assessment.missingParameters;
    const emergencyOnly = missing.length > 0
      && missing.every((param) => param === "emergency_label" || param === "retrospective_approval_days");
    if (emergencyOnly) {
      return connectorText("providers.common.setBothTheEmergencyChangeLabelAndRetrospective2");
    }
    return connectorText("providers.jira.setJiraProjectKeysIssueTypesApprovedStatuses");
  }
  if (connection.scopes.some((scope) => scope.granted === false)) {
    return connectorText("providers.jira.jiraCloudRefusedARequiredReadScopeSo");
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return connectorText("providers.jira.jiraCloudRateLimitedTheTicketListingBefore");
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return connectorText("providers.jira.theJiraCloudTicketListingEndedEarlyDue");
  }
  if (connection.health === "revoked") {
    return connectorText("providers.jira.jiraCloudRefusedTheCredentialsAskTheServer");
  }
  if (run.assessment.coverage !== "complete") {
    return connectorText("providers.jira.theLatestRunDidNotReadJiraCloud");
  }
  return connectorText("providers.jira.noImplementedChangeTicketsMatchedTheConfiguredProjects");
}

function accessEmptyReason(connection: JiraConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.jira.noRunYetReconnectJiraCloudToSample2")
      : connectorText("providers.jira.noRunYetConfigureSettingsOnTestsThen2");
  }
  if (!run.accessRequests) {
    return connectorText("providers.common.theLatestRunPredatesSeparateAccessRequestChecks");
  }
  if (run.failure !== null) {
    return connectorText("providers.jira.theLatestRunCouldNotReadAccessRequest");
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
      ? connectorText("providers.jira.approvedAndAccessGrantedStatusesOverlapMakeThem", { v0: overlapping.join(", ") })
      : connectorText("providers.jira.approvedAndAccessGrantedStatusesOverlappedDuringThe2");
  }
  if (hasUnset && hasOverlap) {
    return overlapping.length > 0
      ? connectorText("providers.jira.setTheMissingJiraAccessRequestTestSettings", { v0: overlapping.join(", ") })
      : connectorText("providers.jira.setTheMissingJiraAccessRequestTestSettings2");
  }
  if (hasUnset) {
    return connectorText("providers.jira.setJiraAccessRequestProjectKeysIssueTypes");
  }
  if (connection.scopes.some((scope) => scope.granted === false)) {
    return connectorText("providers.jira.jiraCloudRefusedARequiredReadScopeSo2");
  }
  if (assessment.coverageReasons.includes("rate_limit")) {
    return connectorText("providers.jira.jiraCloudRateLimitedTheTicketListingBefore2");
  }
  if (assessment.coverageReasons.includes("pagination_gap")) {
    return connectorText("providers.jira.theJiraCloudTicketListingEndedEarlyDue");
  }
  if (connection.health === "revoked") {
    return connectorText("providers.jira.jiraCloudRefusedTheCredentialsAskTheServer");
  }
  if (assessment.coverage !== "complete") {
    return connectorText("providers.jira.theLatestRunDidNotReadJiraCloud2");
  }
  return connectorText("providers.jira.noGrantedAccessRequestTicketsMatchedTheConfigured");
}

type TicketTableKind = "change" | "access";

function TicketsTable({ tickets, kind }: { tickets: readonly JiraTicketResult[]; kind: TicketTableKind }) {
  const { t } = useTranslation("evidence-connectors");
  const isAccess = kind === "access";
  const completionLabel = isAccess ? t("providers.common.granted") : t("providers.common.implemented");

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
    return name ? <Text>{name}</Text> : <Text color="secondary">{t("providers.common.missing")}</Text>;
  };

  const approvalCell = (item: JiraTicketResult) => {
    const approver = actorText(item.approver);
    const showDeadline = !isAccess
      && item.retrospectiveDeadline !== null
      && item.standing !== "retrospectively_approved";
    const deadlineLabel = item.standing === "emergency_approval_pending" ? t("providers.common.due") : t("providers.common.deadline");
    if (!approver && !item.approvalAt) {
      if (showDeadline && item.retrospectiveDeadline) {
        return (
          <TightStack>
            <Text color="secondary">{t("providers.common.noneRecorded")}</Text>
            <Text type="supporting" color="secondary">
              {deadlineLabel} <DateText value={item.retrospectiveDeadline} withTime />
            </Text>
          </TightStack>
        );
      }
      return <Text color="secondary">{t("providers.common.noneRecorded")}</Text>;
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
      : <Text color="secondary">{t("providers.common.notRecorded")}</Text>
  );

  const emergency = (item: JiraTicketResult) =>
    !isAccess && item.standing !== "approved" ? item.emergencyLabelMatched : null;

  const narrowColumns: TableColumn<JiraTicketResult>[] = [{
    key: "ticket",
    header: t("providers.jira.ticket"),
    width: proportional(1),
    renderCell: (item) => {
      const requester = actorText(item.requester);
      const approver = actorText(item.approver);
      const safeLinks = item.linkedPullRequests.filter((pr) => isHttpsLink(pr.url));
      const showDeadline = !isAccess
        && item.retrospectiveDeadline !== null
        && item.standing !== "retrospectively_approved";
      const deadlineLabel = item.standing === "emergency_approval_pending" ? t("providers.common.due") : t("providers.common.deadline");
      const approvalFact = approver && item.approvalAt
        ? <>{t("providers.common.approvedBy")} {approver}, <DateText value={item.approvalAt} withTime /></>
        : approver
          ? t("providers.common.approvedBy2", { v0: approver })
          : item.approvalAt
            ? <>{t("providers.common.approved")} <DateText value={item.approvalAt} withTime /></>
            : null;
      const deadlineFact = showDeadline && item.retrospectiveDeadline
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
              requester ? t("providers.jira.requester", { v0: requester }) : t("providers.jira.requesterMissing"),
              approvalFact,
              deadlineFact,
              item.implementedAt ? <>{completionLabel} <DateText value={item.implementedAt} withTime /></> : null,
            ]}
          />
          <InlineRow>
            {safeLinks.map((pr, index) => (
              <TextLink key={pr.url} href={pr.url} isExternalLink>
                {pullRequestLabel(pr, index)}
              </TextLink>
            ))}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<JiraTicketResult>[] = [
    { key: "ticket", header: t("providers.jira.ticket"), width: proportional(1.5, { minWidth: 0 }), renderCell: ticketCell },
    { key: "requester", header: t("providers.jira.requester2"), width: proportional(0.85, { minWidth: 0 }), renderCell: requesterCell },
    { key: "approval", header: t("providers.common.approval"), width: proportional(1.15, { minWidth: 0 }), renderCell: approvalCell },
    { key: "implemented", header: completionLabel, width: proportional(0.9, { minWidth: 0 }), renderCell: completionCell },
  ];

  return (
    <DifferenceGroups name={isAccess ? t("providers.jira.jiraCloudSampledAccessRequests") : t("providers.jira.jiraCloudSampledChangeTickets")}
      rows={tickets}
      groupKey={(item) => JSON.stringify([item.standing, emergency(item)])}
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
          idKey="key"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
    </DifferenceGroups>
  );
}

/**
 * Resolved test parameters and sampled Jira Cloud change tickets from the latest run.
 */
export default function JiraTicketsRegion({
  connection,
  settingsNamed = false,
}: {
  connection: JiraConnection;
  /** The page's notice names this test's unset or overlapping settings: the region does not repeat them. */
  settingsNamed?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  // A setting the notice already names as missing is left out here, not said again.
  const unset = (key: string) => settingsNamed && isMissing(assessment?.missingParameters, key);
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
      description={t("providers.jira.implementedChangeTicketsFromConfiguredJiraProjects")}
      actions={<ActionLink href={testRecordHref(JIRA_RULE_ID, "settings")} label={t("providers.common.testSettings2")} />}
    >
      <Facts placement="page" aria-label={t("providers.common.changeApprovalCheckParameters")}>
        <MetadataListItem label={t("providers.jira.projects")}>
          {unset("project_keys") ? null : <BreakAtSeparators value={listText(parameters.projectKeys, "projects")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.jira.issueTypes2")}>
          {unset("issue_types") ? null : <BreakAtSeparators value={issueTypesText(parameters.issueTypes)} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.jira.approvedStatuses")}>
          {unset("approved_statuses") ? null : <BreakAtSeparators value={listText(parameters.approvedStatuses, "statuses")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.jira.implementedStatuses")}>
          {unset("implemented_statuses") ? null : <BreakAtSeparators value={listText(parameters.implementedStatuses, "statuses")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.auditPeriod")}>{unset("lookback_days") ? null : daysText(parameters.lookbackDays)}</MetadataListItem>
      </Facts>

      {emergencyPolicy && (
        <Text color="secondary">{emergencyPolicy}</Text>
      )}

      {tickets.length > 0 ? (
        <TicketsTable tickets={tickets} kind="change" />
      ) : settingsNamed && assessment?.missingParameters.length ? (
        <Text color="secondary">
          {t("connectors.unsetNames", { names: missingParameterNames(assessment.missingParameters, PARAMETER_LABELS) })}
        </Text>
      ) : settingsNamed ? null : (
        <Text color="secondary">{changeEmptyReason(connection)}</Text>
      )}

      {assessment?.issueLinkingDisabled && (
        <Text color="secondary">
          {t("providers.jira.jiraIssueLinkingIsDisabledOnThisSite")}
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
  settingsNamed = false,
}: {
  connection: JiraConnection;
  /** The page's notice names this test's unset or overlapping settings: the region does not repeat them. */
  settingsNamed?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  // A setting the notice already names as missing is left out here, not said again.
  const unset = (key: string) => settingsNamed && isMissing(assessment?.missingParameters, key);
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
      description={t("providers.jira.grantedAccessRequestsFromConfiguredJiraProjects")}
      actions={<ActionLink href={testRecordHref(JIRA_ACCESS_RULE_ID, "settings")} label={t("providers.common.testSettings2")} />}
    >
      <Facts placement="page" aria-label={t("providers.common.accessRequestApprovalCheckParameters")}>
        <MetadataListItem label={t("providers.jira.projects")}>
          {unset("project_keys") ? null : <BreakAtSeparators value={listText(parameters.projectKeys, "projects")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.jira.issueTypes2")}>
          {unset("issue_types") ? null : <BreakAtSeparators value={issueTypesText(parameters.issueTypes)} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.jira.approvedStatuses")}>
          {unset("approved_statuses") ? null : <BreakAtSeparators value={listText(parameters.approvedStatuses, "statuses")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.jira.grantedStatuses")}>
          {unset("granted_statuses") ? null : <BreakAtSeparators value={listText(parameters.grantedStatuses, "statuses")} />}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.auditPeriod")}>{unset("lookback_days") ? null : daysText(parameters.lookbackDays)}</MetadataListItem>
      </Facts>

      {tickets.length > 0 ? (
        <TicketsTable tickets={tickets} kind="access" />
      ) : settingsNamed && assessment?.missingParameters.length ? (
        <Text color="secondary">
          {t("connectors.unsetNames", { names: missingParameterNames(assessment.missingParameters, ACCESS_PARAMETER_LABELS) })}
        </Text>
      ) : settingsNamed ? null : (
        <Text color="secondary">{accessEmptyReason(connection)}</Text>
      )}
    </Region>
  );
}

/** Whether `key` (snake case, as the API names settings) is among the missing settings, also in its camel case form. */
function isMissing(missing: readonly string[] | undefined, key: string): boolean {
  const camel = key.replace(/_([a-z])/g, (_, letter: string) => letter.toUpperCase());
  return missing?.some((name) => name === key || name === camel) ?? false;
}
