import { i18n } from "../i18n";
import { testTitle } from "../i18n/testTitles";
import { Trans } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import {
  eventActor,
  eventPerson,
  namesAffectedMember,
  systemActorLabel,
  namedTargets,
  type NamedTarget,
} from "../activity/eventLabels";
import { primaryRecordFilterTarget, recordLinkFor, type LinkedRecordType } from "../activity/recordLinks";
import {
  ActivityScopeError,
  listActivity,
  reviewerEventKinds,
  type ActivityEvent,
} from "../activity/transport";
import type { ApiError, WorkspaceAccess } from "../api";
import { useExampleRoster } from "../example-roles/useExampleRoster";
import { HOME_ACTIVITY_FILTERS, homeRecentActivityKey } from "./recentActivityQuery";
import { personInSentence } from "../program-scope/ScopeRecords";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { RelativeTime } from "../ui/DateText";
import { EmptyState, HomeCard, ListRow, MachineText, Rows } from "../ui/layout";
import { formatCount, viewerDay } from "../ui/format";
import { Person, personName, unknownMemberLabel, type PersonRecord } from "../ui/Person";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";
import { views } from "../workspace-nav";
import { reachesSection, type Section } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import { LoadedAt, metaLine, useHomeRead } from "./homeReads";
import { ActionLink } from "../ui/layout/ActionLink";

const t = i18n.getFixedT(null, "shell-home");

const HEADING_ID = "recent-activity-heading";

const RECORD_TYPE_VIEW: Partial<Record<LinkedRecordType, WorkspaceView>> = {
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
  new_hire: "people",
};

/** Record types whose page lists them behind a narrower grant than the view's first read. */
const RECORD_TYPE_SECTION: Partial<Record<LinkedRecordType, Section>> = {
  internal_audit: "internalAuditsRegister",
  management_review: "managementReviewsRegister",
  custom_rule: "customRulesList",
};

function canOpenTarget(access: WorkspaceAccess, recordType: LinkedRecordType): boolean {
  if (recordType === "document") return reachesSection(access, "evidenceDocuments");
  const view = RECORD_TYPE_VIEW[recordType];
  if (view === undefined || isRoleRestricted(access, view)) return false;
  const section = RECORD_TYPE_SECTION[recordType];
  return section === undefined || reachesSection(access, section);
}

function resolvePersonName(
  member: PersonRecord | string,
  roster: ReadonlyMap<string, string>,
): string {
  if (typeof member !== "string") return personInSentence(member);
  return roster.get(member) ?? unknownMemberLabel();
}

function renderTarget(target: NamedTarget, access: WorkspaceAccess): ReactNode {
  if (target.link?.recordType && canOpenTarget(access, target.link.recordType)) {
    return <Link href={target.link.href} color="inherit"><bdi>{target.value}</bdi></Link>;
  }
  return <bdi>{target.value}</bdi>;
}

type ActivityGroup = {
  event: ActivityEvent;
  target: NamedTarget | undefined;
  events: ActivityEvent[];
};

/** Compare stable record identities, never titles or links to a whole register. */
function latestGroup(events: ActivityEvent[]): ActivityGroup | undefined {
  let latest: ActivityGroup | undefined;
  let previousKey: string | undefined;
  for (const event of events) {
    const record = primaryRecordFilterTarget(event);
    const targets = namedTargets(event);
    const target = targets.find((item) => !item.supporting) ?? targets[0];
    // A scoped read may name the engagement first but identify a different record.
    const key = record?.recordId && target?.link?.recordType === record.recordType && target.link.recordId === record.recordId
      ? JSON.stringify([viewerDay(event.recordedAt), event.kind, event.actorMemberId ?? event.memberId, record.recordType, record.recordId])
      : undefined;
    if (!latest) {
      latest = { event, target, events: [event] };
      previousKey = key;
    } else if (key && key === previousKey) {
      latest.events.push(event);
    } else break;
  }
  return latest;
}

function summary(events: ActivityEvent[]): string {
  if (events.every(({ kind, auditItemId }) =>
    kind.startsWith("audit_request_") && kind !== "audit_request_attachment_read" && auditItemId !== null)) {
    const requests = new Set(events.map((event) => event.auditItemId));
    if (requests.size > 1) return t("activity.updates", { value: formatCount(requests.size) });
    if (events.length === 2) return t("activity.twice");
    return t("activity.times", { value: formatCount(events.length) });
  }
  return t("activity.events", { value: formatCount(events.length) });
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
    ? { id, displayName: roster.get(id) ?? unknownMemberLabel() }
    : actor;
  const label = system ? t(id === "system" ? "activity.system" : "activity.scheduler") : personInSentence(person);
  const sentence = activityText(group, access, roster, <bdi>{label}</bdi>);
  if (system || label === unknownMemberLabel()) return <Text>{sentence}</Text>;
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
  if (namesAffectedMember(event)) {
    const subject = resolvePersonName(eventPerson(event.member, event.memberId), roster);
    // The first administrator adds themselves when they set the workspace up; never "Ada added Ada".
    if (event.memberId === event.actorMemberId) {
      if (event.kind === "member_added") return <>{actorNode} {t("activity.setup")}</>;
      if (event.kind === "access_issued") return <>{actorNode} {t("activity.self")}</>;
      if (event.kind === "member_email_changed") return <>{actorNode} {t("event.member_email_changed")}</>;
    }
    if (event.kind === "member_added") return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.added" components={{ subject: <bdi>{subject}</bdi> }} /></>;
    if (event.kind === "member_role_changed") return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.changed" components={{ subject: <bdi>{subject}</bdi> }} /></>;
    if (event.kind === "member_email_changed") return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.changedEmail" components={{ subject: <bdi>{subject}</bdi> }} /></>;
    if (event.kind === "access_issued") return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.granted" components={{ subject: <bdi>{subject}</bdi> }} /></>;
    if (event.kind === "access_revoked") return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.revoked" components={{ subject: <bdi>{subject}</bdi> }} /></>;
  }

  if (reviewerEventKinds.has(event.kind) && event.auditItemId !== null) {
    const reviewer = resolvePersonName(eventPerson(event.reviewer, event.auditItemId), roster);
    const invited = event.kind === "audit_reviewer_invited";
    const key = primaryTarget
      ? invited ? "activity.inviteTo" : "activity.removeFrom"
      : invited ? "activity.invite" : "activity.remove";
    return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey={key} components={{
      person: <bdi>{reviewer}</bdi>,
      target: <>{primaryTarget && renderTarget(primaryTarget, access)}</>,
    }} /></>;
  }

  if (event.kind === "test_setting_changed" && event.testTitle !== null) {
    const link = event.testRuleId ? recordLinkFor("test", event.testRuleId, event) : null;
    const testNode = link && canOpenTarget(access, "test")
      ? <Link href={link.href} color="inherit"><bdi>{testTitle(event.testTitle)}</bdi></Link>
      : <bdi>{testTitle(event.testTitle)}</bdi>;
    return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.settings" components={{ item: testNode }} /></>;
  }

  if (event.githubRepositoryName !== null) {
    const repo = <MachineText as="span"><bdi>{event.githubRepositoryName}</bdi></MachineText>;
    if (event.kind === "github_repository_selected") return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.selected" components={{ item: repo }} /></>;
    if (event.kind === "github_repository_out_of_scope") {
      return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.scope" components={{ item: repo }} /></>;
    }
  }

  if (event.kind === "example_role_switched" && event.previousMemberId === null) {
    return <>{actorNode} {t("activity.signedIn")}</>;
  }

  if (primaryTarget && i18n.exists(`shell-home:targeted.${event.kind}`)) {
    return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey={`targeted.${event.kind}`} components={{ target: <>{renderTarget(primaryTarget, access)}</> }} /></>;
  }
  if (i18n.exists(`shell-home:event.${event.kind}`)) {
    return <>{actorNode} {t(`event.${event.kind}`)}</>;
  }

  return primaryTarget
    ? <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.unknownTarget" components={{ target: <>{renderTarget(primaryTarget, access)}</> }} /></>
    : <>{actorNode} {t("activity.unknown")}</>;
}

/**
 * The latest workspace activity on Operator Home (DESIGN.md pattern 4), starting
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
    queryKey: homeRecentActivityKey(access),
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

  if (withdrawn) return null;

  const recent = latestGroup(data?.events ?? []);
  const roster = new Map<string, string>(
    rosterState.kind === "ready" && rosterState.roster.workspaceId === access.workspaceId
      ? rosterState.roster.members.map((member) => [member.memberId, member.displayName])
      : [],
  );

  return (
    <HomeCard
      title={t("home.recentActivity")}
      headingId={HEADING_ID}
      meta={data && metaLine([failed && loadedAt && <LoadedAt value={loadedAt} />])}
      actions={<ActionLink href={views.activity.href} label={t("home.viewAll")} />}
    >
      {!data ? (
        failed ? (
          <Text color="secondary">{t("setup.notAvailable")}</Text>
        ) : (
          <DividerRowsSkeleton kind="log" label={t("home.loadingRecentActivity")} rows={1} />
        )
      ) : !recent ? (
        <EmptyState variant="first-use" placement="region">{t("home.noRecentActivityYet")}</EmptyState>
      ) : (
        <Rows aria-label={t("home.recentActivity")}>
          <ListRow
            title={<ActivitySentence group={recent} access={access} roster={roster} />}
            status={<RelativeTime value={recent.event.recordedAt} now={now} isCompact />}
          />
        </Rows>
      )}
    </HomeCard>
  );
}
