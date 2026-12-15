import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, type ReactNode } from "react";
import { ApiError, type NextAuditMilestone, type Overview, type WorkspaceAccess } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { listAuditEngagements } from "../audit-engagements/transport";
import { packHref } from "../framework-packs/pack-display";
import { packsQuery, readinessQuery } from "../framework-packs/queries";
import { ReadinessFigure, readinessWords } from "../framework-packs/Readiness";
import { packKey, type FrameworkReadiness, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { workspaceHref } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { ContentStack, EmptyState, InlineFacts, Region, RingStatCard, StatTile, Tile, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckCounts } from "../WorkspaceOverview";
import { views } from "../workspace-nav";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { milestoneDate } from "./homeDescription";
import { HOME_PREVIEW_LIMIT, LoadedAt, metaLine, useHomeRead } from "./homeReads";

const HEADING_ID = "home-counts-heading";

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

/**
 * One row per active framework: how ready it is, the percentage always with its count, linked to the framework.
 * With none active, activating one is the next step. A failed read is the page's one banner; these counts keep the
 * earlier result, or say they have none. While they load, the skeleton keeps as many rows as this device last saw,
 * so the work queue beneath does not move when they arrive; the first time, it keeps one.
 */
function FrameworkCounts({ access, active, failed, loaded, extra }: {
  access: WorkspaceAccess;
  active: PackSummary[];
  failed: boolean;
  loaded: boolean;
  /** A tile that follows the framework tiles in the same grid (the next audit). */
  extra?: ReactNode;
}) {
  const extraGrid = extra && <TileGrid maxColumns={3} aria-label="Readiness">{extra}</TileGrid>;
  if (!loaded) {
    return (
      <>
        {failed ? <Text color="secondary">Framework counts not available</Text> : <FrameworkRowsSkeleton access={access} />}
        {extraGrid}
      </>
    );
  }
  if (active.length === 0) {
    return (
      <>
        {!isRoleRestricted(access, "frameworks") && (
          <EmptyState variant="first-use" placement="region">
            No active framework. <Link href={views.frameworks.href} hasUnderline>Activate a framework</Link>
          </EmptyState>
        )}
        {extraGrid}
      </>
    );
  }
  return (
    <TileGrid maxColumns={3} aria-label="Readiness">
      {active.map((pack) => <FrameworkTile key={packKey(pack)} access={access} pack={pack} />)}
      {extra}
    </TileGrid>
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

function FrameworkTile({ access, pack }: { access: WorkspaceAccess; pack: PackSummary }) {
  const figure = pack.readiness;
  const explain = figure?.percent === 0 && figure.notMet > 0;
  const detail = useQuery({
    ...readinessQuery(access, pack, null),
    enabled: explain && pack.mappedRequirementCount > 0,
  });
  const label = <Mark kind="framework" id={pack.framework}><Text>{pack.name}</Text></Mark>;
  const link = { href: workspaceHref("frameworks", { pack: packKey(pack) }) };
  if (!figure || figure.percent === null || figure.percent === undefined) {
    const words = figure ? readinessWords(figure, "short") : "No requirement applies";
    return <StatTile {...link} linkLabel={`${pack.name} readiness: ${words}`} label={label} value={<Text color="secondary">{words}</Text>} />;
  }
  const gap = explain ? leadingGap(pack, detail.isError ? undefined : detail.data?.readiness) : undefined;
  return (
    <Tile
      href={packHref(pack, undefined, gap ? "requirements" : undefined)}
      linkLabel={`${pack.name} readiness: ${readinessWords(figure, "long")}${gap ? `. ${gap}` : ""}`}
    >
      {label}
      <ReadinessFigure figure={figure} />
      {gap && <Text type="supporting" color="secondary">{gap}</Text>}
    </Tile>
  );
}

/** Compare UTC calendar days, including the last day of an audit period in its displayed range. */
function milestoneCountdown(milestone: NextAuditMilestone) {
  const day = milestone.kind === "period_ends" ? dayBefore(milestone.date) : milestone.date;
  const today = new Date().toISOString().slice(0, 10);
  const days = (Date.parse(day) - Date.parse(today)) / 86_400_000;
  if (!Number.isFinite(days) || days < 0) return null;
  if (days === 0) return "Today";
  const duration = days === 1 ? "1 day" : `${days} days`;
  if (milestone.kind === "period_starts") return `Starts in ${duration}`;
  return milestone.kind === "period_ends" || milestone.kind === "access_ends" ? `${duration} left` : `In ${duration}`;
}

function NextAuditTile({ access, milestone }: { access: WorkspaceAccess; milestone: NextAuditMilestone }) {
  const title = milestone.engagementTitle.trim();
  const canOpen = !isRoleRestricted(access, "engagements");
  // Read only register summaries. An engagement's pinned evidence does not belong on Home.
  const summary = useQuery({
    queryKey: [...auditEngagementKeys.all(access), "home", milestone.engagementId, title],
    enabled: canOpen,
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
  const when = milestoneDate(milestone);
  const countdown = milestoneCountdown(milestone);
  const period = audit && (audit.asOfOn
    ? `As of ${formatDate(audit.asOfOn)}`
    : `${formatDate(audit.periodFrom)} – ${formatDate(dayBefore(audit.periodUntil))}`);
  const showPeriod = period && milestone.kind !== "as_of";
  const periodMilestone = milestone.kind === "period_ends" || milestone.kind === "period_starts";
  const reviewed = audit && (audit.reviewedItems ?? Math.max(0, audit.reviewItems - audit.itemsToReview));
  const progress = audit && reviewed != null
    ? audit.reviewItems === 0 ? "No review items" : `${reviewed} of ${reviewed + audit.itemsToReview} reviewed`
    : null;
  const flagged = audit?.flaggedItems ? `${audit.flaggedItems} flagged` : null;
  const link = canOpen ? {
    href: workspaceHref("engagements", { engagement: milestone.engagementId }),
    linkLabel: [`Next audit: ${title}`, when, showPeriod && period, countdown, progress, flagged].filter(Boolean).join(", "),
  } : {};
  return (
    <Tile {...link}>
      <InlineFacts items={["Next audit", countdown]} />
      <Text>{title}</Text>
      {showPeriod && <Text type="supporting" color="secondary">{period}</Text>}
      {(!showPeriod || !periodMilestone) && <Text type="supporting" color="secondary">{when}</Text>}
      {progress && <InlineFacts items={[progress, flagged]} />}
    </Tile>
  );
}

/** Checks passing of all checks as a ring, with the other results named beside it. */
function ChecksPassingCard({ access, overview }: { access: WorkspaceAccess; overview: Overview }) {
  const { total, passed, failed, insufficientEvidence } = overview;
  const rest = [
    failed > 0 && `${failed} failed`,
    insufficientEvidence > 0 && `${insufficientEvidence} insufficient evidence`,
  ].filter((fact): fact is string => Boolean(fact));
  const link = isRoleRestricted(access, "evidence")
    ? {}
    : { href: workspaceHref("evidence", { result: "passed" }), linkLabel: `Checks passing: ${passed} of ${total}` };
  return (
    <RingStatCard
      {...link}
      label={<Text color="secondary">Checks passing</Text>}
      ring={{ value: passed, max: total, centre: passed, caption: `of ${total}`, label: `Checks passing: ${passed} of ${total}` }}
      context={rest.length > 0
        ? rest.map((fact) => <Text key={fact} color="secondary">{fact}</Text>)
        : <Text color="secondary">Every check passes</Text>}
    />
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
 * Coverage as counts with their totals: check results, then each active framework's readiness. A percentage appears
 * only as a framework's readiness, and always with its count. No stage cards.
 */
export default function HomeCounts({ access, overview, onAccessChange }: {
  access: WorkspaceAccess;
  overview: Overview | undefined;
  onAccessChange: (error?: ApiError) => void;
}) {
  const hasChecks = Boolean(overview && overview.total > 0);
  const { active, failed, withdrawn, loaded, loadedAt } = useFrameworkCounts(access, onAccessChange);
  const showsFrameworks = access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts") && !withdrawn;
  const milestone = access.workspaceId !== "demo" ? overview?.nextAuditMilestone ?? undefined : undefined;
  const nextAudit = milestone && <NextAuditTile access={access} milestone={milestone} />;
  return (
    <Region
      title="Coverage"
      headingId={HEADING_ID}
      meta={metaLine([
        overview?.latestCheckedAt && <>Latest check · <DateText value={overview.latestCheckedAt} withTime /></>,
        failed && loaded && loadedAt && <LoadedAt label="Framework counts loaded" value={loadedAt} />,
      ])}
    >
      <ContentStack>
        {overview && hasChecks && (
          <TileGrid maxColumns={3} aria-label="Readiness at a glance">
            <ChecksPassingCard access={access} overview={overview} />
          </TileGrid>
        )}
        {overview && hasChecks ? <CheckCounts access={access} overview={overview} /> : <NoChecks access={access} />}
        {showsFrameworks ? (
          <FrameworkCounts access={access} active={active} failed={failed} loaded={loaded} extra={nextAudit} />
        ) : nextAudit && <TileGrid maxColumns={3} aria-label="Readiness">{nextAudit}</TileGrid>}
      </ContentStack>
    </Region>
  );
}
