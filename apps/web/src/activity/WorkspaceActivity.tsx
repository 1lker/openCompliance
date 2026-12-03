import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { controlEventLabels } from "./controlEventLabels";
import {
  auditStatementRead,
  checkExceptionEventLabels,
  documentEventLabels,
  exampleRoleSwitched,
  policyEventLabels,
  statementExported,
  type ActivityEvent,
} from "./transport";
import { useWorkspaceActivity } from "./useWorkspaceActivity";

const labels = new Map([
  ...controlEventLabels,
  ...checkExceptionEventLabels,
  ...policyEventLabels,
  ...documentEventLabels,
  ["access_issued", "Access granted"],
  ["access_revoked", "Access revoked"],
  ["member_added", "Member added"],
  ["member_role_changed", "Member role changed"],
  [statementExported, "Statement exported"],
  [auditStatementRead, "Pinned statement viewed"],
  ["audit_github_window_sample_pinned", "Audit collection window pinned"],
  ["audit_check_read", "Pinned check viewed"],
  ["audit_engagement_created", "Audit engagement created"],
  ["audit_engagement_read", "Audit engagement viewed"],
  ["audit_engagement_revoked", "Audit engagement revoked"],
  ["audit_reviewer_invited", "Reviewer invited to an audit engagement"],
  ["audit_reviewer_removed", "Reviewer removed from an audit engagement"],
  ["audit_engagement_released", "Audit engagement released to the audit team"],
  ["audit_access_extended", "Audit team access extended"],
  ["audit_engagement_completed", "Audit engagement completed"],
  ["audit_engagement_reopened", "Audit engagement reopened"],
  ["audit_feedback_read", "Audit feedback viewed"],
  ["audit_feedback_recorded", "Audit feedback recorded"],
  ["audit_handoff_exported", "Audit handoff exported"],
  ["audit_manual_evidence_read", "Pinned manual evidence viewed"],
  ["audit_report_read", "Pinned external report viewed"],
  ["evidence_exported", "Evidence exported"],
  ["evidence_read", "Evidence viewed"],
  ["external_finding_created", "External finding created"],
  ["external_finding_read", "External finding viewed"],
  ["external_report_recorded", "External report recorded"],
  ["github_evidence_captured", "GitHub evidence captured"],
  ["github_remediation_assigned", "GitHub remediation assigned"],
  ["github_remediation_verified", "GitHub remediation verified"],
  ["github_schedule_configured", "GitHub schedule updated"],
  ["github_window_collected", "GitHub collection window recorded"],
  ["oidc_identity_linked", "Identity linked"],
  ["review_disposition_recorded", "Review disposition recorded"],
  ["review_follow_up_opened", "Review follow-up opened"],
  ["review_follow_up_responded", "Review follow-up response recorded"],
  ["review_follow_up_resolved", "Review follow-up resolved"],
  ["review_read", "Check review viewed"],
  ["signed_in", "Signed in"],
  ["signed_out", "Signed out"],
  [exampleRoleSwitched, "Example role switched"],
]);

const targets = [
  ["Check", "checkId"],
  ["External finding", "externalFindingId"],
  ["Audit engagement", "auditEngagementId"],
  ["Audit item", "auditItemId"],
  ["Control", "controlId"],
  ["Revision", "controlRevision"],
  ["Statement", "applicabilityStatementId"],
  ["Policy", "policyId"],
  ["Revision", "policyRevision"],
  ["Document", "documentId"],
  ["Version", "documentVersion"],
] as const;

function ActivityId({ label, value }: { label: string; value: string }) {
  return (
    <Text type="supporting">
      {label}: <Code size="inherit" style={{ overflowWrap: "anywhere" }}><bdi>{value}</bdi></Code>
    </Text>
  );
}

/** Audit team events whose item is the reviewer, and access changes whose item is the recorded change. */
const reviewerEvents: ReadonlySet<string> = new Set(["audit_reviewer_invited", "audit_reviewer_removed"]);
const accessChangeEvents: ReadonlySet<string> = new Set(["audit_access_extended", "audit_engagement_reopened"]);

function ActivityText({ label, value }: { label: string; value: string }) {
  return <Text type="supporting" style={{ overflowWrap: "anywhere" }}>{label}: <bdi>{value}</bdi></Text>;
}

/** A target by its name where the server sent one: the engagement by its title, the reviewer by name. */
function ActivityTarget({ event, label, field }: { event: ActivityEvent; label: string; field: (typeof targets)[number][1] }) {
  const value = event[field];
  if (value === null) return null;
  if (field === "auditEngagementId" && event.auditEngagementTitle !== null) {
    return <ActivityText label={label} value={event.auditEngagementTitle} />;
  }
  if (field === "auditItemId" && accessChangeEvents.has(event.kind)) return null;
  if (field === "auditItemId" && reviewerEvents.has(event.kind)) {
    return event.reviewerDisplayName !== null
      ? <ActivityText label="Reviewer" value={event.reviewerDisplayName} />
      : <ActivityId label="Reviewer" value={String(value)} />;
  }
  return <ActivityId label={label} value={String(value)} />;
}

function ActivityRow({ event }: { event: ActivityEvent }) {
  return (
    <ListItem
      label={<Text weight="semibold">{labels.get(event.kind) ?? "Recorded activity"}</Text>}
      description={(
        <VStack gap={1}>
          <HStack gap={3} wrap="wrap">
            <Text type="supporting"><CheckTimestamp value={event.recordedAt} /></Text>
            {event.previousMemberId !== null && <ActivityId label="From member" value={event.previousMemberId} />}
            <ActivityId label={event.previousMemberId !== null ? "To member" : "Member"} value={event.memberId} />
          </HStack>
          {targets.some(([, field]) => event[field] !== null) && (
            <HStack gap={3} wrap="wrap">
              {targets.map(([label, field]) => <ActivityTarget key={field} event={event} label={label} field={field} />)}
            </HStack>
          )}
          {event.accessEndsOn !== null && (
            <Text type="supporting">Access until <DateText value={event.accessEndsOn} /></Text>
          )}
          {event.accessChangeReason !== null && <ActivityText label="Reason" value={event.accessChangeReason} />}
        </VStack>
      )}
    />
  );
}

export default function WorkspaceActivity({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { state, loadOlder, retry } = useWorkspaceActivity(access, onAccessChange);
  if (state.kind === "loading") return <WorkspacePending view="activity" />;
  if (state.kind === "unavailable") {
    return (
      <EmptyState
        title="Activity unavailable"
        description="Could not confirm access to activity in this workspace."
        headingLevel={2}
        actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }
  if (state.kind === "error") {
    return <Banner status="error" role="alert" title="Could not load activity" endContent={<Button label="Retry" onClick={retry} />} />;
  }
  if (state.kind !== "ready") return null;
  if (!state.events.length) {
    return <EmptyState title="No activity yet" description="Recorded workspace events will appear here." headingLevel={2} />;
  }

  return (
    <VStack as="section" aria-label="Recorded workspace activity" gap={3}>
      <List aria-label="Activity events" hasDividers>
        {state.events.map((event) => <ActivityRow key={event.id} event={event} />)}
      </List>
      {state.paging === "error" && <Text as="p" role="alert">Could not load older activity.</Text>}
      {state.nextBefore !== null && (
        <VStack hAlign="start">
          <Button
            label={state.paging === "error" ? "Retry loading older activity" : "Load older activity"}
            variant="secondary"
            isLoading={state.paging === "loading"}
            style={{ minHeight: "var(--spacing-11)" }}
            onClick={() => void loadOlder()}
          />
        </VStack>
      )}
    </VStack>
  );
}
