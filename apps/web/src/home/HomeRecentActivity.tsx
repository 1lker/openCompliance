import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import {
  actionLabel,
  eventActor,
  eventPerson,
  systemActorLabel,
  namedTargets,
  type NamedTarget,
} from "../activity/eventLabels";
import { DEFAULT_ACTIVITY_FILTERS, type ActivityQueryFilters, type ActivityRecordType } from "../activity/filters";
import { primaryRecordFilterTarget, recordLinkFor } from "../activity/recordLinks";
import {
  ActivityScopeError,
  listActivity,
  reviewerEventKinds,
  type ActivityEvent,
} from "../activity/transport";
import { activityKeys } from "../activity/useWorkspaceActivity";
import type { ApiError, WorkspaceAccess } from "../api";
import { useExampleRoster } from "../example-roles/useExampleRoster";
import { personInSentence } from "../program-scope/ScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { EmptyState, HomeCard, ListRow, MachineText, RowGroup, RowGroups, Rows } from "../ui/layout";
import { formatDate } from "../ui/format";
import { Person, personName, UNKNOWN_MEMBER_LABEL, type PersonRecord } from "../ui/Person";
import { DividerRowsSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { views } from "../workspace-nav";
import { reachesSection, type Section } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import { HOME_PREVIEW_LIMIT, LoadedAt, metaLine, useHomeRead } from "./homeReads";
import { ActionLink } from "../ui/layout/ActionLink";

const HEADING_ID = "recent-activity-heading";

/** Home lists what changed; people signing in is routine and stays in the Activity log. */
const HOME_ACTIVITY_FILTERS: ActivityQueryFilters = { ...DEFAULT_ACTIVITY_FILTERS, leaveOutKinds: ["signed_in"] };

const RECORD_TYPE_VIEW: Partial<Record<ActivityRecordType, WorkspaceView>> = {
  control: "controls",
  policy: "policies",
  check: "evidence",
  engagement: "engagements",
  finding: "findings",
  statement: "applicability-statements",
  risk: "risk-register",
  incident: "incidents",
  vulnerability: "vulnerabilities",
  vendor: "vendors",
  dsr: "data-subject-requests",
  internal_audit: "internal-audits",
  management_review: "internal-audits",
  nonconformity: "internal-audits",
  change: "changes",
  processing: "processing-activities",
  trust_center: "trust-center",
  api_token: "api-tokens",
  custom_rule: "tests",
  member: "members",
  connector: "connectors",
  test: "tests",
};

/** Record types whose page lists them behind a narrower grant than the view's first read. */
const RECORD_TYPE_SECTION: Partial<Record<ActivityRecordType, Section>> = {
  internal_audit: "internalAuditsRegister",
  management_review: "managementReviewsRegister",
  custom_rule: "customRulesList",
};

function canOpenTarget(access: WorkspaceAccess, recordType: ActivityRecordType): boolean {
  if (recordType === "document") return reachesSection(access, "evidenceDocuments");
  const view = RECORD_TYPE_VIEW[recordType];
  if (view === undefined || isRoleRestricted(access, view)) return false;
  const section = RECORD_TYPE_SECTION[recordType];
  return section === undefined || reachesSection(access, section);
}

function activityRowsKey(access: WorkspaceAccess) {
  return `open-compliance.home-recent-activity-rows:${sessionScopeKey(access).join("|")}`;
}

function rememberedActivityRows(access: WorkspaceAccess): number | undefined {
  try {
    const raw = window.localStorage.getItem(activityRowsKey(access));
    if (raw === null || !/^\d+$/.test(raw)) return undefined;
    const parsed = Number(raw);
    return parsed <= HOME_PREVIEW_LIMIT ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function rememberActivityRows(access: WorkspaceAccess, count: number) {
  try {
    window.localStorage.setItem(activityRowsKey(access), String(Math.min(HOME_PREVIEW_LIMIT, count)));
  } catch {
    // Without storage, Home reserves the default five skeleton rows.
  }
}

function resolvePersonName(
  member: PersonRecord | string,
  roster: ReadonlyMap<string, string>,
): string {
  if (typeof member !== "string") return personInSentence(member);
  return roster.get(member) ?? UNKNOWN_MEMBER_LABEL;
}

function renderTarget(target: NamedTarget, access: WorkspaceAccess): ReactNode {
  if (target.link && canOpenTarget(access, target.link.recordType)) {
    return <Link href={target.link.href} color="inherit"><bdi>{target.value}</bdi></Link>;
  }
  return <bdi>{target.value}</bdi>;
}

/** Proper nouns and acronyms that keep their initial capital when moved after an active verb. */
const KEEP_CAPITAL_PREFIXES = [
  "API ", "AWS", "Azure", "BambooHR", "Bitbucket", "Cloudflare", "CrowdStrike", "Datadog", "Deel",
  "DigitalOcean", "DPIA", "GitHub", "GitLab", "Google", "Heroku", "ISMS", "ISO ", "Jamf", "Jira",
  "JumpCloud", "Kandji", "KnowBe4", "Linear", "Microsoft", "MongoDB", "Netlify", "Okta", "PagerDuty",
  "Prowler", "Render", "Rippling", "Slack", "SOC ", "Supabase", "Trust Center", "Vercel", "1Password",
];

function lowerLeadWord(phrase: string): string {
  if (KEEP_CAPITAL_PREFIXES.some((prefix) => phrase.startsWith(prefix))) return phrase;
  return phrase.charAt(0).toLowerCase() + phrase.slice(1);
}

/**
 * Verbs for workspace events whose `actionLabel` names an object that would duplicate or clash with
 * the target record title. Each entry yields `<Actor> <verb> <target>` (or `<fallback>` without one).
 */
const KIND_PREDICATES: Record<string, { withTarget: string; withoutTarget: string }> = {
  signed_in: { withTarget: "signed in", withoutTarget: "signed in" },
  signed_out: { withTarget: "signed out", withoutTarget: "signed out" },
  example_role_switched: { withTarget: "switched example role", withoutTarget: "switched example role" },
  policy_revision_recorded: { withTarget: "recorded a draft of", withoutTarget: "recorded a policy revision" },
  policy_revision_reviewed: { withTarget: "reviewed", withoutTarget: "reviewed a policy revision" },
  policy_revision_published: { withTarget: "published", withoutTarget: "published a policy revision" },
  policy_acknowledged: { withTarget: "acknowledged", withoutTarget: "acknowledged a policy" },
  policy_acknowledgement_assigned: {
    withTarget: "assigned acknowledgements for",
    withoutTarget: "assigned policy acknowledgements",
  },
  policy_acknowledgement_reminded: {
    withTarget: "sent an acknowledgement reminder for",
    withoutTarget: "sent a policy acknowledgement reminder",
  },
  policy_acknowledgement_reassigned: {
    withTarget: "reassigned an acknowledgement for",
    withoutTarget: "reassigned a policy acknowledgement",
  },
  policy_control_linked: { withTarget: "linked a policy to", withoutTarget: "linked a policy to a control" },
  policy_control_unlinked: { withTarget: "unlinked a policy from", withoutTarget: "unlinked a policy from a control" },
  policy_control_link_restored: { withTarget: "restored a policy link to", withoutTarget: "restored a policy link to a control" },
  framework_requirement_mapped: {
    withTarget: "mapped a framework requirement to",
    withoutTarget: "mapped a framework requirement to a control",
  },
  framework_requirement_unmapped: {
    withTarget: "unmapped a framework requirement from",
    withoutTarget: "unmapped a framework requirement from a control",
  },
  control_created: { withTarget: "created", withoutTarget: "created a control" },
  control_revised: { withTarget: "revised", withoutTarget: "revised a control" },
  control_evidence_attached: { withTarget: "linked evidence to", withoutTarget: "linked evidence to a control" },
  control_manual_evidence_recorded: {
    withTarget: "recorded manual evidence for",
    withoutTarget: "recorded manual evidence for a control",
  },
  control_evidence_requested: { withTarget: "requested evidence for", withoutTarget: "requested control evidence" },
  control_evidence_submitted: { withTarget: "submitted evidence for", withoutTarget: "submitted control evidence" },
  control_evidence_submission_reviewed: {
    withTarget: "reviewed submitted evidence for",
    withoutTarget: "reviewed submitted control evidence",
  },
  control_evidence_request_reassigned: {
    withTarget: "reassigned an evidence request for",
    withoutTarget: "reassigned an evidence request",
  },
  control_evidence_request_due_date_changed: {
    withTarget: "changed the due date on",
    withoutTarget: "changed an evidence request due date",
  },
  check_exception_proposed: { withTarget: "proposed a check exception for", withoutTarget: "proposed a check exception" },
  check_exception_approved: { withTarget: "approved a check exception for", withoutTarget: "approved a check exception" },
  check_exception_rejected: { withTarget: "rejected a check exception for", withoutTarget: "rejected a check exception" },
  check_exception_withdrawn: { withTarget: "withdrew a check exception for", withoutTarget: "withdrew a check exception" },
  check_exception_retest_linked: {
    withTarget: "linked a verified retest for",
    withoutTarget: "linked a verified exception retest",
  },
  risk_acceptance_proposed: { withTarget: "proposed a risk acceptance for", withoutTarget: "proposed a risk acceptance" },
  risk_acceptance_approved: { withTarget: "approved a risk acceptance for", withoutTarget: "approved a risk acceptance" },
  risk_acceptance_rejected: { withTarget: "rejected a risk acceptance for", withoutTarget: "rejected a risk acceptance" },
  risk_acceptance_withdrawn: { withTarget: "withdrew a risk acceptance for", withoutTarget: "withdrew a risk acceptance" },
  risk_closed: { withTarget: "closed", withoutTarget: "closed a risk" },
  risk_reopened: { withTarget: "reopened", withoutTarget: "reopened a risk" },
  record_comment_added: { withTarget: "commented on", withoutTarget: "added a comment" },
  record_comment_edited: { withTarget: "edited a comment on", withoutTarget: "edited a comment" },
  record_comment_deleted: { withTarget: "deleted a comment on", withoutTarget: "deleted a comment" },
  record_comment_thread_resolved: { withTarget: "resolved a comment thread on", withoutTarget: "resolved a comment thread" },
  record_comment_thread_reopened: { withTarget: "reopened a comment thread on", withoutTarget: "reopened a comment thread" },
  risk_treatment_item_cancelled: {
    withTarget: "cancelled a treatment plan item on",
    withoutTarget: "cancelled a risk treatment plan item",
  },
  document_uploaded: { withTarget: "uploaded", withoutTarget: "uploaded a document" },
  document_downloaded: { withTarget: "downloaded", withoutTarget: "downloaded a document" },
  document_access_denied: { withTarget: "was refused access to", withoutTarget: "was refused document access" },
  audit_request_answer_prepared: { withTarget: "prepared an audit request answer for", withoutTarget: "prepared an audit request answer" },
  audit_engagement_created: { withTarget: "created", withoutTarget: "created an audit engagement" },
  audit_engagement_assurance_set: {
    withTarget: "updated the audit type and scope for",
    withoutTarget: "updated audit type and scope",
  },
  audit_engagement_evidence_added: {
    withTarget: "added evidence to",
    withoutTarget: "added evidence to an audit engagement",
  },
  audit_engagement_released: { withTarget: "released", withoutTarget: "released an audit engagement" },
  audit_engagement_completed: { withTarget: "completed", withoutTarget: "completed an audit engagement" },
  audit_engagement_revoked: { withTarget: "revoked", withoutTarget: "revoked an audit engagement" },
  audit_engagement_reopened: { withTarget: "reopened", withoutTarget: "reopened an audit engagement" },
  audit_access_extended: { withTarget: "extended audit access for", withoutTarget: "extended audit team access" },
  audit_feedback_recorded: { withTarget: "recorded audit feedback on", withoutTarget: "recorded audit feedback" },
  audit_handoff_exported: { withTarget: "exported a handoff package for", withoutTarget: "exported an audit handoff" },
  review_disposition_recorded: {
    withTarget: "recorded a review disposition for",
    withoutTarget: "recorded a review disposition",
  },
  review_follow_up_opened: { withTarget: "opened a follow-up on", withoutTarget: "opened a review follow-up" },
  review_follow_up_responded: {
    withTarget: "responded to a follow-up on",
    withoutTarget: "responded to a review follow-up",
  },
  review_follow_up_resolved: { withTarget: "resolved a follow-up on", withoutTarget: "resolved a review follow-up" },
  external_finding_created: { withTarget: "recorded finding", withoutTarget: "recorded an external finding" },
  external_report_recorded: { withTarget: "recorded a report for", withoutTarget: "recorded an external report" },
  external_report_file_downloaded: {
    withTarget: "downloaded a report file for",
    withoutTarget: "downloaded an external report file",
  },
  applicability_statement_exported: { withTarget: "exported", withoutTarget: "exported a statement of applicability" },
  evidence_exported: { withTarget: "exported evidence for", withoutTarget: "exported evidence" },
  github_evidence_captured: { withTarget: "captured GitHub evidence for", withoutTarget: "captured GitHub evidence" },
  github_remediation_assigned: {
    withTarget: "assigned a GitHub remediation for",
    withoutTarget: "assigned a GitHub remediation",
  },
  github_remediation_verified: {
    withTarget: "verified a GitHub remediation for",
    withoutTarget: "verified a GitHub remediation",
  },
  github_remediation_migrated: {
    withTarget: "moved a GitHub remediation to connector remediation for",
    withoutTarget: "moved a GitHub remediation to connector remediation",
  },
  sign_in_throttled: {
    withTarget: "triggered sign-in throttling",
    withoutTarget: "triggered sign-in throttling",
  },
  oidc_policy_invalidated: {
    withTarget: "ended sign-in sessions after an identity provider policy change",
    withoutTarget: "ended sign-in sessions after an identity provider policy change",
  },
};

const PASSIVE_LABEL = /^(.+) (created|updated|revised|approved|rejected|published|recorded|uploaded|downloaded|exported|imported|removed|added|revoked|completed|reopened|closed|verified|assigned|reassigned|submitted|dismissed|edited|generated|proposed|confirmed|disconnected|reconnected|connected|linked|unlinked|pinned|unpinned|viewed|refused|captured|changed|rotated|fixed|paused|resumed|extended|anonymised|withdrawn|screened|selected|defined|decided|sent)$/;

type ActivityGroup = {
  event: ActivityEvent;
  target: NamedTarget | undefined;
  events: ActivityEvent[];
};

/** Compare stable record identities, never titles or links to a whole register. */
function recentGroups(events: ActivityEvent[]): ActivityGroup[] {
  const groups: ActivityGroup[] = [];
  let previousKey: string | undefined;
  for (const event of events) {
    const record = primaryRecordFilterTarget(event);
    const targets = namedTargets(event);
    const target = targets.find((item) => !item.supporting) ?? targets[0];
    // A scoped read may name the engagement first but identify a different record.
    const key = record?.recordId && target?.link?.recordType === record.recordType && target.link.recordId === record.recordId
      ? JSON.stringify([utcDay(event.recordedAt), event.kind, event.actorMemberId ?? event.memberId, record.recordType, record.recordId])
      : undefined;
    const last = groups.at(-1);
    if (last && key && key === previousKey) {
      last.events.push(event);
    } else {
      if (groups.length === HOME_PREVIEW_LIMIT) break;
      groups.push({ event, target, events: [event] });
    }
    previousKey = key;
  }
  return groups;
}

function summary(events: ActivityEvent[]): string {
  if (events.every(({ kind, auditItemId }) =>
    kind.startsWith("audit_request_") && kind !== "audit_request_attachment_read" && auditItemId !== null)) {
    const requests = new Set(events.map((event) => event.auditItemId));
    if (requests.size > 1) return `updated ${requests.size} audit requests`;
    if (events.length === 2) return "updated one audit request twice";
    return `updated one audit request ${events.length} times`;
  }
  return `recorded ${events.length} events`;
}

function ActivitySentence({
  group,
  access,
  roster,
}: {
  group: ActivityGroup;
  access: WorkspaceAccess;
  roster: ReadonlyMap<string, string>;
}) {
  const actor = eventActor(group.event);
  const id = typeof actor === "string" ? actor : actor.id;
  const system = systemActorLabel(id);
  const person = typeof actor === "string"
    ? { id, displayName: roster.get(id) ?? UNKNOWN_MEMBER_LABEL }
    : actor;
  const label = system ?? personInSentence(person);
  const sentence = activityText(group, access, roster, <bdi>{label}</bdi>);
  if (system || label === UNKNOWN_MEMBER_LABEL) return <Text>{sentence}</Text>;
  // The sentence already names departed members. Give the avatar just the name so Person
  // does not append a second status after the action or expose an ID for a blank name.
  return <Person inline person={{ id, displayName: personName(person) }} nameContent={sentence} />;
}

function activityText(
  { event, events, target: primaryTarget }: ActivityGroup,
  access: WorkspaceAccess,
  roster: ReadonlyMap<string, string>,
  actorNode: ReactNode,
) {
  if (events.length > 1 && primaryTarget) {
    return <>{actorNode} {summary(events)} · {renderTarget(primaryTarget, access)}</>;
  }

  // Membership and audit-team events name the affected person as their object.
  if (event.actorMemberId !== null) {
    const subject = resolvePersonName(eventPerson(event.member, event.memberId), roster);
    // The first administrator adds themselves when they set the workspace up; never "Ada added Ada".
    if (event.memberId === event.actorMemberId) {
      if (event.kind === "member_added") return <>{actorNode} set up the workspace</>;
      if (event.kind === "access_issued") return <>{actorNode} issued a sign-in link for themselves</>;
    }
    if (event.kind === "member_added") return <>{actorNode} added <bdi>{subject}</bdi></>;
    if (event.kind === "member_role_changed") return <>{actorNode} changed the role of <bdi>{subject}</bdi></>;
    if (event.kind === "access_issued") return <>{actorNode} granted access to <bdi>{subject}</bdi></>;
    if (event.kind === "access_revoked") return <>{actorNode} revoked access for <bdi>{subject}</bdi></>;
  }

  if (reviewerEventKinds.has(event.kind) && event.auditItemId !== null) {
    const reviewer = resolvePersonName(eventPerson(event.reviewer, event.auditItemId), roster);
    const verb = event.kind === "audit_reviewer_invited" ? "invited" : "removed";
    const prep = event.kind === "audit_reviewer_invited" ? "to" : "from";
    if (primaryTarget) {
      return <>{actorNode} {verb} <bdi>{reviewer}</bdi> {prep} {renderTarget(primaryTarget, access)}</>;
    }
    return <>{actorNode} {verb} <bdi>{reviewer}</bdi></>;
  }

  if (event.kind === "test_setting_changed" && event.testTitle !== null) {
    const link = event.testRuleId ? recordLinkFor("test", event.testRuleId, event) : null;
    const testNode = link && canOpenTarget(access, "test")
      ? <Link href={link.href} color="inherit"><bdi>{event.testTitle}</bdi></Link>
      : <bdi>{event.testTitle}</bdi>;
    return <>{actorNode} updated test settings for {testNode}</>;
  }

  if (event.githubRepositoryName !== null) {
    const repo = <MachineText as="span"><bdi>{event.githubRepositoryName}</bdi></MachineText>;
    if (event.kind === "github_repository_selected") return <>{actorNode} selected repository {repo}</>;
    if (event.kind === "github_repository_out_of_scope") {
      return <>{actorNode} marked repository {repo} out of scope</>;
    }
  }

  if (event.kind === "example_role_switched" && event.previousMemberId === null) {
    return <>{actorNode} signed in</>;
  }

  const explicit = KIND_PREDICATES[event.kind];
  if (explicit) {
    if (primaryTarget && explicit.withTarget !== explicit.withoutTarget) {
      return <>{actorNode} {explicit.withTarget} {renderTarget(primaryTarget, access)}</>;
    }
    return <>{actorNode} {explicit.withoutTarget}</>;
  }

  const label = actionLabel(event);
  if (label.endsWith(" check run")) {
    return <>{actorNode} ran {label.slice(0, -" check run".length)} checks</>;
  }
  if (label.endsWith(" tests ran")) {
    return <>{actorNode} ran {label.slice(0, -" tests ran".length)} tests</>;
  }
  const passive = PASSIVE_LABEL.exec(label);
  if (passive) {
    const [, noun = "", verb = ""] = passive;
    const objectNoun = lowerLeadWord(noun);
    if (primaryTarget) {
      return <>{actorNode} {verb} {objectNoun} {renderTarget(primaryTarget, access)}</>;
    }
    return <>{actorNode} {verb} {objectNoun}</>;
  }
  const fallback = lowerLeadWord(label);
  if (primaryTarget) {
    const recorded = fallback.startsWith("recorded ") ? fallback : `recorded ${fallback}`;
    return <>{actorNode} {recorded} for {renderTarget(primaryTarget, access)}</>;
  }
  return <>{actorNode} {fallback}</>;
}

/** The UTC day of a recorded moment ("2026-12-12"), the key of its day group. */
function utcDay(value: string | number): string {
  return new Date(value).toISOString().slice(0, 10);
}

function byDay(groups: ActivityGroup[]) {
  const days: Array<{ key: string; groups: ActivityGroup[] }> = [];
  for (const group of groups) {
    const key = utcDay(group.event.recordedAt);
    const last = days.at(-1);
    if (last && last.key === key) last.groups.push(group);
    else days.push({ key, groups: [group] });
  }
  return days;
}

function dayLabel(day: string, now: number): string {
  if (day === utcDay(now)) return "Today";
  if (day === utcDay(now - 86_400_000)) return "Yesterday";
  return formatDate(day);
}

const relative = new Intl.RelativeTimeFormat("en");

function elapsed(value: string, now: number): string {
  const minutes = Math.floor((now - Date.parse(value)) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return relative.format(-minutes, "minute");
  if (minutes < 1440) return relative.format(-Math.floor(minutes / 60), "hour");
  return relative.format(-Math.floor(minutes / 1440), "day");
}

/**
 * Five recent workspace activity sentences on Operator Home (DESIGN.md pattern 4), each starting
 * with the actor's display name, with `View all` linking to Activity. Reads the Activity list without
 * sign-ins, and feeds the page's single `HomeReadsBanner` on failure while keeping its earlier list.
 */
export default function HomeRecentActivity({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const query = useQuery({
    queryKey: activityKeys.page(access, null, HOME_ACTIVITY_FILTERS),
    queryFn: ({ signal }) => listActivity(access, null, withRequestTimeout(signal), HOME_ACTIVITY_FILTERS),
  });
  const { state: rosterState } = useExampleRoster(true);

  const refused = isAuthError(query.error) ? query.error : undefined;
  useEffect(() => {
    if (refused) onAccessChange(refused);
  }, [refused, onAccessChange]);

  const withdrawn = query.error instanceof ActivityScopeError
    || isAuthError(query.error)
    || isNotFoundError(query.error);
  const failed = !withdrawn && query.isError;
  const data = withdrawn ? undefined : query.data;
  const loadedAt = !withdrawn && query.dataUpdatedAt > 0
    ? new Date(query.dataUpdatedAt).toISOString()
    : undefined;
  const { refetch } = query;
  const retry = useCallback(() => {
    void refetch();
  }, [refetch]);

  useHomeRead("activity", { failed, hasResult: Boolean(data), retry });

  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => window.clearInterval(timer);
  }, []);

  const recent = recentGroups(data?.events ?? []);
  const recentCount = data ? recent.length : undefined;
  useEffect(() => {
    if (recentCount !== undefined) rememberActivityRows(access, recentCount);
  }, [access, recentCount]);

  if (withdrawn) return null;

  const remembered = rememberedActivityRows(access);
  const roster = new Map<string, string>(
    rosterState.kind === "ready" && rosterState.roster.workspaceId === access.workspaceId
      ? rosterState.roster.members.map((member) => [member.memberId, member.displayName])
      : [],
  );

  return (
    <HomeCard
      title="Recent activity"
      headingId={HEADING_ID}
      meta={data && metaLine([failed && loadedAt && <LoadedAt value={loadedAt} />])}
      actions={<ActionLink href={views.activity.href} label="View all" />}
    >
      {!data ? (
        failed ? (
          <Text color="secondary">Not available</Text>
        ) : (
          remembered === 0 ? (
            <RegionSkeleton as="ul" label="Loading recent activity" rows={3} />
          ) : (
            <DividerRowsSkeleton kind="log" label="Loading recent activity" rows={remembered ?? HOME_PREVIEW_LIMIT} />
          )
        )
      ) : recent.length === 0 ? (
        <EmptyState variant="first-use" placement="region">No recent activity yet.</EmptyState>
      ) : (
        <RowGroups>
          {byDay(recent).map((day) => (
            <RowGroup key={day.key} label={dayLabel(day.key, now)}>
              <Rows aria-label={dayLabel(day.key, now)}>
                {day.groups.map((group) => (
                  <ListRow
                    key={group.event.id}
                    title={<ActivitySentence group={group} access={access} roster={roster} />}
                    meta={(
                      <Text type="supporting" color="secondary" hasTabularNumbers>
                        <DateText value={group.event.recordedAt} timeOnly /> · {elapsed(group.event.recordedAt, now)}
                      </Text>
                    )}
                  />
                ))}
              </Rows>
            </RowGroup>
          ))}
        </RowGroups>
      )}
    </HomeCard>
  );
}
