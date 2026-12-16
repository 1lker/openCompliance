import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { Trans } from "react-i18next";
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

const t = i18n.getFixedT(null, "shell-home");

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
  "Prowler", t("nav.render"), t("nav.rippling"), t("nav.slack"), "SOC ", t("nav.supabase"), t("nav.trustCenter"), t("nav.vercel"), "1Password",
];

function lowerLeadWord(phrase: string): string {
  if (KEEP_CAPITAL_PREFIXES.some((prefix) => phrase.startsWith(prefix))) return phrase;
  return phrase.charAt(0).toLowerCase() + phrase.slice(1);
}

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
      if (event.kind === "member_added") return <>{actorNode} {t("activity.setup")}</>;
      if (event.kind === "access_issued") return <>{actorNode} {t("activity.self")}</>;
    }
    if (event.kind === "member_added") return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.added" components={{ subject: <bdi>{subject}</bdi> }} /></>;
    if (event.kind === "member_role_changed") return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.changed" components={{ subject: <bdi>{subject}</bdi> }} /></>;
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
      ? <Link href={link.href} color="inherit"><bdi>{event.testTitle}</bdi></Link>
      : <bdi>{event.testTitle}</bdi>;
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

  const label = actionLabel(event);
  if (label.endsWith(" check run")) {
    return <>{actorNode} {t("activity.checks", { name: label.slice(0, -" check run".length) })}</>;
  }
  if (label.endsWith(" tests ran")) {
    return <>{actorNode} {t("activity.tests", { name: label.slice(0, -" tests ran".length) })}</>;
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
    const recorded = fallback.startsWith("recorded ") ? fallback : t("activity.recorded", { label: fallback });
    return <>{actorNode} <Trans ns="shell-home" t={t} i18nKey="activity.for" values={{ recorded }} components={{ target: <>{renderTarget(primaryTarget, access)}</> }} /></>;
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
  if (day === utcDay(now)) return t("home.today");
  if (day === utcDay(now - 86_400_000)) return t("home.yesterday");
  return formatDate(day);
}

function elapsed(value: string, now: number): string {
  const relative = new Intl.RelativeTimeFormat(i18n.language);
  const minutes = Math.floor((now - Date.parse(value)) / 60_000);
  if (minutes < 1) return t("shell.justNow");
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
      title={t("home.recentActivity")}
      headingId={HEADING_ID}
      meta={data && metaLine([failed && loadedAt && <LoadedAt value={loadedAt} />])}
      actions={<ActionLink href={views.activity.href} label={t("home.viewAll")} />}
    >
      {!data ? (
        failed ? (
          <Text color="secondary">{t("setup.notAvailable")}</Text>
        ) : (
          remembered === 0 ? (
            <RegionSkeleton as="ul" label={t("home.loadingRecentActivity")} rows={3} />
          ) : (
            <DividerRowsSkeleton kind="log" label={t("home.loadingRecentActivity")} rows={remembered ?? HOME_PREVIEW_LIMIT} />
          )
        )
      ) : recent.length === 0 ? (
        <EmptyState variant="first-use" placement="region">{t("home.noRecentActivityYet")}</EmptyState>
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
