import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { ApiError, type CheckStatus, type NextAuditMilestone, type Overview, type WorkspaceAccess } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { listAuditEngagements } from "../audit-engagements/transport";
import { entryName, entryPack, entryReadiness, frameworkEntries, isEntryActive, type FrameworkEntry } from "../framework-packs/frameworkFamilies";
import { packHref } from "../framework-packs/pack-display";
import { packsQuery, readinessQuery } from "../framework-packs/queries";
import { readinessWords } from "../framework-packs/Readiness";
import { packKey, type FrameworkReadiness, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { myWorkQuery } from "../my-work/queries";
import { workspaceHref } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { RelativeTime } from "../ui/DateText";
import {
  EmptyState, HomeCard, HomeFigure, HomeNote, MeterLine, MeterList, StackedBar, StatLines, TightStack, UrgencyText,
  type HomeSwatch,
} from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";
import { Mark } from "../ui/marks/Mark";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_FORMS } from "../ui/status/CheckResultBadge";
import { views } from "../workspace-nav";
import { meets, reachesSection } from "../workspace-session/capabilities";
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
      No checks recorded yet.{!isRoleRestricted(access, "connectors") && <> <TextLink href={workspaceHref("connectors")}>Set up a connector</TextLink></>}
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
 * One active framework in the Frameworks card, as the Frameworks page lists it (SOC 2 once, over its active
 * categories): its mark and name (the link to the framework) with the percentage at the end, its readiness bar, and the
 * count the percentage stands for; at 0% what most of its unmet requirements lack.
 */
function FrameworkLine({ access, entry, pack }: { access: WorkspaceAccess; entry: FrameworkEntry; pack: PackSummary }) {
  const figure = entryReadiness(entry);
  const label = entryName(entry);
  const explain = figure?.percent === 0 && figure.notMet > 0;
  const detail = useQuery({
    ...readinessQuery(access, pack, null),
    enabled: explain && pack.mappedRequirementCount > 0,
  });
  const name = <Mark kind="framework" id={pack.framework}><Text>{label}</Text></Mark>;
  const hasPercent = Boolean(figure && figure.percent !== null && figure.percent !== undefined);
  const gap = hasPercent && explain ? leadingGap(pack, detail.isError ? undefined : detail.data?.readiness) : undefined;
  const words = figure ? readinessWords(figure, hasPercent ? "long" : "short") : "No requirement applies";
  const count = figure && hasPercent
    ? `${figure.met} of ${figure.applicable} ${figure.applicable === 1 ? "requirement" : "requirements"} met`
    : words;
  return (
    <MeterLine
      name={isRoleRestricted(access, "frameworks") ? name : (
        <Link
          color="inherit"
          href={hasPercent ? packHref(pack, undefined, gap ? "requirements" : undefined) : workspaceHref("frameworks", { pack: packKey(pack) })}
          label={`${label} readiness: ${words}${gap ? `. ${gap}` : ""}`}
        >
          {name}
        </Link>
      )}
      figure={figure && hasPercent ? `${figure.percent}%` : undefined}
      bar={figure && hasPercent
        ? <ProgressBar label="Readiness" isLabelHidden value={figure.met} max={Math.max(figure.applicable, 1)} formatValueLabel={() => readinessWords(figure, "short")} />
        : undefined}
      detail={gap ? `${count} · ${gap}` : count}
    />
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

/** The countdown as the card's large figure and its unit: "15" "days left", "3" "days to go", "Today". */
function countdownFigure(countdown: string): { value: string; unit?: string } {
  if (countdown === "today") return { value: "Today" };
  const match = /^(?:in )?(\d+) (days?)(?: (left))?$/.exec(countdown);
  if (!match) return { value: countdown };
  return { value: match[1]!, unit: match[3] ? `${match[2]} left` : `${match[2]} to go` };
}

/**
 * The next audit, with no frame: the time left as its large figure (from the queue's UTC day, never the device clock),
 * the engagement (a link for a member who can open it), its milestone and, when the register summary has them, the
 * review counts with the flagged items marked.
 */
function NextAudit({ access, milestone }: { access: WorkspaceAccess; milestone: NextAuditMilestone }) {
  const title = milestone.engagementTitle.trim();
  const canOpen = !isRoleRestricted(access, "engagements");
  // Observe the queue already fetched by HomeQueue, in its scope. Never start a second read or use the device clock.
  const scope = meets(access, "program_management:workspace") ? "everyone" : "mine";
  const queue = useQuery({ ...myWorkQuery(access, scope), enabled: false, select: (work) => work.asOf });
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
  const figure = countdown ? countdownFigure(countdown) : null;
  return (
    <HomeCard
      title="Next audit"
      footer={progress && (
        <>
          <Text type="supporting" color="secondary" hasTabularNumbers>{progress}</Text>
          {flagged > 0 && <UrgencyText tone="danger">{`${flagged} flagged`}</UrgencyText>}
        </>
      )}
    >
      <TightStack>
        {figure ? <HomeFigure value={figure.value} unit={figure.unit} /> : <Text type="large" weight="medium">{date}</Text>}
        {canOpen
          ? <Link color="inherit" href={workspaceHref("engagements", { engagement: milestone.engagementId })}><Text weight="medium">{title}</Text></Link>
          : <Text weight="medium">{title}</Text>}
        {countdown && <HomeNote>{date}</HomeNote>}
      </TightStack>
      {audit && <AuditPhases audit={audit} />}
    </HomeCard>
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

/** Each result's part of the chart and its swatch, in the result palette of the check badges. */
const RESULT_SWATCHES: Record<CheckStatus, HomeSwatch> = {
  failed: "failed",
  insufficient_evidence: "insufficient",
  passed: "passed",
  not_applicable: "neutral",
};

/**
 * The checks as one bar of their results, and under it a line per result as its legend: its swatch, its name and its
 * count. Each line opens Evidence filtered to that result for a member who can open Evidence.
 */
function ChecksBlock({ access, overview }: { access: WorkspaceAccess; overview: Overview }) {
  const { total, passed } = overview;
  const results = checkResults(overview);
  const canOpen = !isRoleRestricted(access, "evidence");
  const denominator = ` of ${total} ${total === 1 ? "check" : "checks"}`;
  return (
    <>
      <StackedBar parts={results.map(([result, count]) => ({ key: result, count, swatch: RESULT_SWATCHES[result] }))} />
      <StatLines
        label="Check results"
        items={results.map(([result, count]) => {
          const label = CHECK_RESULT_FORMS[result].label;
          return {
            key: result,
            label,
            count,
            swatch: RESULT_SWATCHES[result],
            href: canOpen ? workspaceHref("evidence", { result }) : undefined,
            linkLabel: `${label}: ${count}${denominator}`,
          };
        })}
      />
      {passed === total && <HomeNote>Every check passes</HomeNote>}
    </>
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
  const activeCount = frameworkEntries(active).filter(isEntryActive).length;
  useEffect(() => {
    if (loaded) rememberFrameworkRows(access, activeCount);
  }, [access, loaded, activeCount]);
  useHomeRead("counts", { failed, hasResult: loaded, retry });
  return { active, failed, withdrawn, loaded, loadedAt: packs.dataUpdatedAt ? new Date(packs.dataUpdatedAt).toISOString() : undefined };
}

/**
 * The Checks card: a bar of the results with a line per result, and how long ago the latest check ran. Before any
 * check is recorded, the step that records them.
 */
export function HomeChecks({ access, overview }: { access: WorkspaceAccess; overview: Overview | undefined }) {
  const hasChecks = Boolean(overview && overview.total > 0);
  return (
    <HomeCard
      title="Checks"
      level={3}
      meta={overview?.latestCheckedAt && <>Checked <RelativeTime value={overview.latestCheckedAt} isCompact /></>}
      footer={hasChecks && !isRoleRestricted(access, "evidence") && <ActionLink href={workspaceHref("evidence")} label="Open Evidence" />}
    >
      {overview && hasChecks ? <ChecksBlock access={access} overview={overview} /> : <NoChecks access={access} />}
    </HomeCard>
  );
}

/**
 * The Frameworks card: each active framework's readiness, a percentage only beside its count, never a score over all
 * of them. Left out where the member's scope offers no packs, or none is active and the member cannot activate one.
 */
export function HomeFrameworks({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { active, failed, withdrawn, loaded, loadedAt } = useFrameworkCounts(access, onAccessChange);
  const canActivate = !isRoleRestricted(access, "frameworks");
  const showsFrameworks = access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts") && !withdrawn
    && !(loaded && active.length === 0 && !canActivate);
  if (!showsFrameworks) return null;
  return (
    <HomeCard
      title="Frameworks"
      level={3}
      meta={failed && loaded && loadedAt && <LoadedAt label="Framework counts loaded" value={loadedAt} />}
      actions={canActivate && loaded && active.length > 0 && <ActionLink href={views.frameworks.href} label="View all" />}
    >
      {!loaded && (
        failed ? <Text color="secondary">Framework counts not available</Text> : <FrameworkRowsSkeleton access={access} />
      )}
      {loaded && active.length === 0 && (
        <EmptyState variant="first-use" placement="region">
          No active framework. <TextLink href={views.frameworks.href}>Activate a framework</TextLink>
        </EmptyState>
      )}
      {loaded && active.length > 0 && (
        <MeterList label="Readiness">
          {frameworkEntries(active).filter(isEntryActive).map((entry) => {
            const pack = entryPack(entry);
            return pack && <FrameworkLine key={entry.key} access={access} entry={entry} pack={pack} />;
          })}
        </MeterList>
      )}
    </HomeCard>
  );
}

/** The People card: policy acknowledgements and training completion, each a count of the assigned ones done. */
export function HomePeople({ access }: { access: WorkspaceAccess }) {
  const shares = usePeopleShares(access);
  return <PeopleShares shares={shares} />;
}
