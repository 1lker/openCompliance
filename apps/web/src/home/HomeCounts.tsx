import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect } from "react";
import { ApiError, type CheckStatus, type NextAuditMilestone, type Overview, type WorkspaceAccess } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { listAuditEngagements } from "../audit-engagements/transport";
import { packHref } from "../framework-packs/pack-display";
import { packsQuery, readinessQuery } from "../framework-packs/queries";
import { ReadinessFigure, readinessWords } from "../framework-packs/Readiness";
import { packKey, type FrameworkReadiness, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { myWorkQuery } from "../my-work/queries";
import { workspaceHref } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { RelativeTime } from "../ui/DateText";
import { AsideSection, ContentStack, EmptyState, InlineRow, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_FORMS, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { StatusMark } from "../ui/status/StatusMark";
import { views } from "../workspace-nav";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { milestoneDate } from "./homeDescription";
import { AuditPhases } from "./AuditPhases";
import { HOME_PREVIEW_LIMIT, LoadedAt, useHomeRead } from "./homeReads";
import { PeopleShares, usePeopleShares } from "./PeopleShares";

function frameworkRowsKey(access: WorkspaceAccess) {
  return `open-compliance.home-framework-rows:${sessionScopeKey(access).join("|")}`;
}

/** How many active frameworks this member's Coverage listed on this device the last time, at most the preview limit. A damaged value is ignored. */
function rememberedFrameworkRows(access: WorkspaceAccess): number | undefined {
  try {
    const raw = window.localStorage.getItem(frameworkRowsKey(access));
    if (raw === null || !/^\d+$/.test(raw)) return undefined;
    return Math.min(HOME_PREVIEW_LIMIT, Number(raw));
  } catch {
    return undefined;
  }
}

function rememberFrameworkRows(access: WorkspaceAccess, count: number) {
  try {
    window.localStorage.setItem(frameworkRowsKey(access), String(count));
  } catch {
    // Without storage, Home keeps the one-row loading skeleton.
  }
}

/**
 * The placeholder while the packs load: as many framework rows as this device last saw, and one the first time or where
 * it saw the one-line empty state, as the queue and Recent activity reserve.
 */
function FrameworkRowsSkeleton({ access }: { access: WorkspaceAccess }) {
  const label = "Loading active frameworks";
  const remembered = rememberedFrameworkRows(access);
  return <RegionSkeleton label={label} rows={remembered || 1} />;
}

/**
 * No check is recorded yet: checks come from a connected source, so setting one up is the next step. Connectors lists
 * every source, not only GitHub, which a server may not offer.
 */
function NoChecks({ access }: { access: WorkspaceAccess }) {
  return (
    <EmptyState variant="first-use" placement="region">
      No checks recorded yet.{!isRoleRestricted(access, "connectors") && <> <Link href={workspaceHref("connectors")} hasUnderline>Set up a connector</Link></>}
    </EmptyState>
  );
}

/** A gap can cite several requirements, and several gaps can cite the same requirement. */
function leadingGap(pack: PackSummary, detail?: FrameworkReadiness) {
  const unmapped = pack.requirementCount - pack.mappedRequirementCount;
  let count = unmapped;
  let reason = "a mapped control";
  if (detail && detail.figure.met === pack.readiness?.met && detail.figure.applicable === pack.readiness.applicable) {
    const unmet = new Set(detail.requirements.map((row) => row.identifier));
    for (const [part, need] of [
      [detail.policies, "a policy in force"],
      [detail.evidenceDocuments, "evidence documents"],
      [detail.controls, "current control evidence"],
      [detail.checks, "passing checks"],
    ] as const) {
      const affected = new Set(part.missing.flatMap((gap) => gap.requirements).filter((id) => unmet.has(id)));
      if (affected.size > count) {
        count = affected.size;
        reason = need;
      }
    }
  }
  if (count <= 0) return "View unmet requirements";
  return count === 1 ? `1 requirement needs ${reason}` : `${count} requirements need ${reason}`;
}

/**
 * One active framework in the facts column: its mark and name (the link to the framework), its readiness bar with the
 * percentage and the count it is made of, and at 0% what most of its unmet requirements lack.
 */
function FrameworkLine({ access, pack }: { access: WorkspaceAccess; pack: PackSummary }) {
  const figure = pack.readiness;
  const explain = figure?.percent === 0 && figure.notMet > 0;
  const detail = useQuery({
    ...readinessQuery(access, pack, null),
    enabled: explain && pack.mappedRequirementCount > 0,
  });
  const name = <Mark kind="framework" id={pack.framework}><Text>{pack.name}</Text></Mark>;
  const hasPercent = Boolean(figure && figure.percent !== null && figure.percent !== undefined);
  const gap = hasPercent && explain ? leadingGap(pack, detail.isError ? undefined : detail.data?.readiness) : undefined;
  const words = figure ? readinessWords(figure, hasPercent ? "long" : "short") : "No requirement applies";
  return (
    <TightStack>
      {isRoleRestricted(access, "frameworks") ? name : (
        <Link
          color="inherit"
          href={hasPercent ? packHref(pack, undefined, gap ? "requirements" : undefined) : workspaceHref("frameworks", { pack: packKey(pack) })}
          label={`${pack.name} readiness: ${words}${gap ? `. ${gap}` : ""}`}
        >
          {name}
        </Link>
      )}
      {figure && hasPercent
        ? <ReadinessFigure figure={figure} isLabelHidden />
        : <Text type="supporting" color="secondary">{words}</Text>}
      {gap && <Text type="supporting" color="secondary">{gap}</Text>}
    </TightStack>
  );
}

/** Compare UTC calendar days, including the last day of an audit period in its displayed range. */
function milestoneCountdown(milestone: NextAuditMilestone, asOf: string) {
  const day = milestone.kind === "period_ends" ? dayBefore(milestone.date) : milestone.date;
  const today = new Date(asOf).toISOString().slice(0, 10);
  const days = (Date.parse(day) - Date.parse(today)) / 86_400_000;
  if (!Number.isFinite(days) || days < 0) return null;
  if (days === 0) return "today";
  const duration = days === 1 ? "1 day" : `${days} days`;
  return milestone.kind === "period_ends" || milestone.kind === "access_ends" ? `${duration} left` : `in ${duration}`;
}

/** The countdown as the block's large figure: "15 days left", "In 3 days", "Today". */
function sentenceCase(text: string) {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/**
 * The next audit, with no frame: the time left as its large figure (from the queue's UTC day, never the device clock),
 * the engagement (a link for a member who can open it), its milestone and, when the register summary has them, the
 * review counts with the flagged items marked.
 */
function NextAudit({ access, milestone }: { access: WorkspaceAccess; milestone: NextAuditMilestone }) {
  const title = milestone.engagementTitle.trim();
  const canOpen = !isRoleRestricted(access, "engagements");
  // Observe the queue already fetched by HomeQueue. Never start a second read or use the device clock.
  const queue = useQuery({ ...myWorkQuery(access), enabled: false, select: (work) => work.asOf });
  // Read only register summaries. An engagement's pinned evidence does not belong on Home.
  const summary = useQuery({
    queryKey: [...auditEngagementKeys.all(access), "home", milestone.engagementId, title],
    enabled: canOpen,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      let after: string | undefined;
      do {
        const page = await listAuditEngagements(after, withRequestTimeout(signal), { q: title });
        if (!sameMemberScope(access, page.access)) return null;
        const match = page.engagements.find((row) => row.id === milestone.engagementId && row.workspaceId === access.workspaceId);
        if (match) return match;
        after = page.nextAfter ?? undefined;
      } while (after);
      return null;
    },
  });
  const audit = canOpen && !summary.isError ? summary.data : null;
  const countdown = queue.isSuccess ? milestoneCountdown(milestone, queue.data) : null;
  const date = milestoneDate(milestone);
  const reviewed = audit && (audit.reviewedItems ?? Math.max(0, audit.reviewItems - audit.itemsToReview));
  const progress = audit && reviewed != null
    ? audit.reviewItems === 0 ? "No review items" : `${reviewed} of ${reviewed + audit.itemsToReview} reviewed`
    : null;
  const flagged = audit?.flaggedItems ?? 0;
  return (
    <AsideSection title="Next audit" level={2}>
      <Text type="large" weight="medium" hasTabularNumbers>{countdown ? sentenceCase(countdown) : date}</Text>
      {canOpen
        ? <Link color="inherit" href={workspaceHref("engagements", { engagement: milestone.engagementId })}>{title}</Link>
        : <Text>{title}</Text>}
      {countdown && <Text type="supporting" color="secondary">{date}</Text>}
      {progress && (
        <InlineRow as="span">
          <Text type="supporting" color="secondary" hasTabularNumbers>{progress}</Text>
          {flagged > 0 && <StatusMark form="attention" label={`${flagged} flagged`} />}
        </InlineRow>
      )}
      {audit && <AuditPhases audit={audit} />}
    </AsideSection>
  );
}

/** Home's lead (DESIGN.md pattern 4): the next open audit, when one has an upcoming date. */
export function HomeNextAudit({ access, overview }: { access: WorkspaceAccess; overview: Overview | undefined }) {
  const milestone = access.workspaceId !== "demo" ? overview?.nextAuditMilestone ?? undefined : undefined;
  return milestone ? <NextAudit access={access} milestone={milestone} /> : null;
}

function checkResults(overview: Overview): [CheckStatus, number][] {
  const { total, passed, failed, insufficientEvidence } = overview;
  const notApplicable = Math.max(0, total - failed - insufficientEvidence - passed);
  const results: [CheckStatus, number][] = [
    ["failed", failed],
    ["insufficient_evidence", insufficientEvidence],
    ["passed", passed],
  ];
  if (notApplicable > 0) results.push(["not_applicable", notApplicable]);
  return results;
}

/** Each result's part of the bar takes the colour of the result's badge. */
const RESULT_VARIANTS: Record<CheckStatus, BarSegment["variant"]> = {
  failed: "error",
  insufficient_evidence: "warning",
  passed: "success",
  not_applicable: "neutral",
};

/**
 * The checks as their total, one bar of the results, then a line per result: the count first, then the result's badge
 * (a plain label at zero). Each line opens Evidence filtered to that result for a member who can open Evidence.
 */
function ChecksBlock({ access, overview }: { access: WorkspaceAccess; overview: Overview }) {
  const { total, passed } = overview;
  const results = checkResults(overview);
  const canOpen = !isRoleRestricted(access, "evidence");
  const denominator = ` of ${total} ${total === 1 ? "check" : "checks"}`;
  return (
    <ContentStack role="group" aria-label="Check results">
      <Text type="large" weight="medium" hasTabularNumbers>{total}</Text>
      <SegmentedBar
        total={results.reduce((sum, [, count]) => sum + count, 0)}
        segments={results.map(([result, count]) => ({ label: CHECK_RESULT_FORMS[result].label, count, variant: RESULT_VARIANTS[result] }))}
        tone="muted"
        hasLegend={false}
      />
      <TightStack>
        {results.map(([result, count]) => {
          const label = CHECK_RESULT_FORMS[result].label;
          const line = (
            <InlineRow as="span">
              <Text hasTabularNumbers>{count}<VisuallyHidden>{denominator}</VisuallyHidden></Text>
              {count > 0 ? <CheckResultBadge result={result} /> : <Text color="secondary">{label}</Text>}
            </InlineRow>
          );
          return canOpen ? (
            <Link key={result} color="inherit" href={workspaceHref("evidence", { result })} label={`${label}: ${count}${denominator}`}>
              {line}
            </Link>
          ) : <Fragment key={result}>{line}</Fragment>;
        })}
        {passed === total && <Text type="supporting" color="secondary">Every check passes</Text>}
      </TightStack>
    </ContentStack>
  );
}

/**
 * The framework counts' read. Only a refused session asks the workspace to check it again; a scope that offers no
 * packs, or an answer that is not a list of packs, takes these counts away and leaves the rest of Home alone. A
 * member whose capabilities do not reach the packs never reads them, so the refusal cannot end their session.
 */
function useFrameworkCounts(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const packs = useQuery({
    ...packsQuery(access),
    enabled: access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts"),
  });
  const refused = packs.error instanceof ApiError && (packs.error.status === 401 || packs.error.status === 403)
    ? packs.error
    : undefined;
  useEffect(() => {
    if (refused) onAccessChange(refused);
  }, [refused, onAccessChange]);
  const withdrawn = Boolean(packs.error && isScopeFailure(packs.error));
  const active = packs.data?.filter((pack) => pack.active) ?? [];
  const failed = packs.isError && !withdrawn;
  const { refetch } = packs;
  const retry = useCallback(() => void refetch(), [refetch]);
  const loaded = Boolean(packs.data);
  const activeCount = active.length;
  useEffect(() => {
    if (loaded) rememberFrameworkRows(access, activeCount);
  }, [access, loaded, activeCount]);
  useHomeRead("counts", { failed, hasResult: loaded, retry });
  return { active, failed, withdrawn, loaded, loadedAt: packs.dataUpdatedAt ? new Date(packs.dataUpdatedAt).toISOString() : undefined };
}

/**
 * Home's facts column (DESIGN.md pattern 4), with no frames: the checks (their total, a bar of the results and a line
 * per result, and when the latest one ran), then each active framework's readiness, then how many policy
 * acknowledgements are recorded and how many assigned trainings are complete. A percentage appears only as a
 * framework's readiness, and always with its count.
 */
export default function HomeCounts({ access, overview, onAccessChange }: {
  access: WorkspaceAccess;
  overview: Overview | undefined;
  onAccessChange: (error?: ApiError) => void;
}) {
  const hasChecks = Boolean(overview && overview.total > 0);
  const { active, failed, withdrawn, loaded, loadedAt } = useFrameworkCounts(access, onAccessChange);
  const canActivate = !isRoleRestricted(access, "frameworks");
  const showsFrameworks = access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts") && !withdrawn
    && !(loaded && active.length === 0 && !canActivate);
  const shares = usePeopleShares(access);
  return (
    <>
      <AsideSection title="Checks">
        {overview && hasChecks ? <ChecksBlock access={access} overview={overview} /> : <NoChecks access={access} />}
        {overview?.latestCheckedAt && (
          <Text type="supporting" color="secondary">Latest check <RelativeTime value={overview.latestCheckedAt} /></Text>
        )}
      </AsideSection>
      {showsFrameworks && (
        <AsideSection
          title="Frameworks"
          meta={failed && loaded && loadedAt && <LoadedAt label="Framework counts loaded" value={loadedAt} />}
        >
          {!loaded && (
            failed ? <Text color="secondary">Framework counts not available</Text> : <FrameworkRowsSkeleton access={access} />
          )}
          {loaded && active.length === 0 && (
            <EmptyState variant="first-use" placement="region">
              No active framework. <Link href={views.frameworks.href} hasUnderline>Activate a framework</Link>
            </EmptyState>
          )}
          {loaded && active.length > 0 && (
            <ContentStack role="group" aria-label="Readiness">
              {active.map((pack) => <FrameworkLine key={packKey(pack)} access={access} pack={pack} />)}
            </ContentStack>
          )}
        </AsideSection>
      )}
      <PeopleShares shares={shares} />
    </>
  );
}
