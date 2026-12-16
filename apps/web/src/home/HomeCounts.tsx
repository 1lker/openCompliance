import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect } from "react";
import { ApiError, type CheckStatus, type NextAuditMilestone, type Overview, type WorkspaceAccess } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { listAuditEngagements } from "../audit-engagements/transport";
import { packsQuery, readinessQuery } from "../framework-packs/queries";
import { ReadinessFigure, readinessWords } from "../framework-packs/Readiness";
import { packKey, type FrameworkReadiness, type PackSummary } from "../framework-packs/transport";
import { packHref } from "../framework-packs/pack-display";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { myWorkQuery } from "../my-work/queries";
import { workspaceHref } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, EmptyState, InlineRow, ProgressFigure, ProgressRing, Region, TightStack, Tile, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_FORMS, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { views } from "../workspace-nav";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { milestoneDate } from "./homeDescription";
import { AuditPhases } from "./AuditPhases";
import { HOME_PREVIEW_LIMIT, LoadedAt, metaLine, useHomeRead } from "./homeReads";
import { usePeopleShareTiles } from "./PeopleShares";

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
 * One active framework inside the Frameworks tile: its mark and name over its readiness bar, and what holds it at 0%.
 * Its name opens the framework, at its unmet requirements when a gap is named.
 */
function FrameworkLine({ access, pack }: { access: WorkspaceAccess; pack: PackSummary }) {
  const figure = pack.readiness;
  const explain = figure?.percent === 0 && figure.notMet > 0;
  const detail = useQuery({
    ...readinessQuery(access, pack, null),
    enabled: explain && pack.mappedRequirementCount > 0,
  });
  const name = (href: string, label: string) => (
    <Link color="inherit" href={href} label={label}>
      <Mark kind="framework" id={pack.framework}><Text type="supporting">{pack.name}</Text></Mark>
    </Link>
  );
  if (!figure || figure.percent === null || figure.percent === undefined) {
    const words = figure ? readinessWords(figure, "short") : "No requirement applies";
    return (
      <TightStack>
        {name(workspaceHref("frameworks", { pack: packKey(pack) }), `${pack.name} readiness: ${words}`)}
        <Text type="supporting" color="secondary">{words}</Text>
      </TightStack>
    );
  }
  const gap = explain ? leadingGap(pack, detail.isError ? undefined : detail.data?.readiness) : undefined;
  return (
    <TightStack>
      {name(
        packHref(pack, undefined, gap ? "requirements" : undefined),
        `${pack.name} readiness: ${readinessWords(figure, "long")}${gap ? `. ${gap}` : ""}`,
      )}
      <ReadinessFigure figure={figure} isLabelHidden />
      {gap && <Text type="supporting" color="secondary">{gap}</Text>}
    </TightStack>
  );
}

/** Every active framework in one tile; its title opens Frameworks, each line its own framework. */
function FrameworksTile({ access, packs }: { access: WorkspaceAccess; packs: PackSummary[] }) {
  const canOpen = !isRoleRestricted(access, "frameworks");
  return (
    <Tile>
      {canOpen ? <Link color="inherit" href={views.frameworks.href}>Frameworks</Link> : <Text>Frameworks</Text>}
      <ContentStack>
        {packs.map((pack) => <FrameworkLine key={packKey(pack)} access={access} pack={pack} />)}
      </ContentStack>
    </Tile>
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

function NextAuditTile({ access, milestone }: { access: WorkspaceAccess; milestone: NextAuditMilestone }) {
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
  const when = countdown ? `${milestoneDate(milestone)} (${countdown})` : milestoneDate(milestone);
  const reviewed = audit && (audit.reviewedItems ?? Math.max(0, audit.reviewItems - audit.itemsToReview));
  const progress = audit && reviewed != null
    ? audit.reviewItems === 0 ? "No review items" : `${reviewed} of ${reviewed + audit.itemsToReview} reviewed`
    : null;
  const flagged = audit?.flaggedItems ? `${audit.flaggedItems} flagged` : null;
  const review = [progress, flagged].filter(Boolean).join(", ");
  const link = canOpen ? {
    href: workspaceHref("engagements", { engagement: milestone.engagementId }),
    linkLabel: [`Next audit: ${title}`, when, review].filter(Boolean).join(", "),
  } : {};
  return (
    <Tile {...link}>
      <Text>Next audit</Text>
      <Heading level={3}>{countdown ? countdown.replace(/^in /, "In ").replace(/^today$/, "Today") : milestoneDate(milestone)}</Heading>
      <Text color="secondary" maxLines={1}>{title}</Text>
      {audit && reviewed != null && audit.reviewItems > 0 && (
        <ProgressFigure label="Reviewed" isLabelHidden value={reviewed} max={reviewed + audit.itemsToReview} />
      )}
      {review && <Text type="supporting" color="secondary">{review}</Text>}
      {audit && <AuditPhases audit={audit} />}
    </Tile>
  );
}

/** The ring shows the share passing. Its centre supplies one denominator for all the result links. */
function ChecksTile({ access, overview }: { access: WorkspaceAccess; overview: Overview }) {
  const { total, passed, failed, insufficientEvidence } = overview;
  const notApplicable = Math.max(0, total - failed - insufficientEvidence - passed);
  const results: [CheckStatus, number][] = [
    ["failed", failed],
    ["insufficient_evidence", insufficientEvidence],
    ["passed", passed],
  ];
  if (notApplicable > 0) results.push(["not_applicable", notApplicable]);
  const canOpen = !isRoleRestricted(access, "evidence");
  const denominator = ` of ${total} ${total === 1 ? "check" : "checks"}`;
  return (
    <Tile>
      <Text>Checks</Text>
      <InlineRow role="group" aria-label="Check results">
        <ProgressRing value={passed} max={total} centre={total} caption="total" label={`Checks passing: ${passed} of ${total}`} />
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
      </InlineRow>
    </Tile>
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
 * Coverage as three equal tiles: check results, every active framework's readiness in one tile, and the next audit led
 * by the time left, with its review progress and phase; then the share of policy acknowledgements recorded and of
 * assigned training completed. A percentage
 * always appears with its count. No stage cards.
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
  const frameworks = showsFrameworks && loaded ? active : [];
  const shares = usePeopleShareTiles(access);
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
        {!hasChecks && <NoChecks access={access} />}
        {(hasChecks || frameworks.length > 0 || shares.length > 0 || milestone) && (
          <TileGrid maxColumns={3} aria-label={frameworks.length || shares.length || milestone ? "Readiness" : "Checks"}>
            {overview && hasChecks && <ChecksTile access={access} overview={overview} />}
            {frameworks.length > 0 && <FrameworksTile access={access} packs={frameworks} />}
            {milestone && <NextAuditTile access={access} milestone={milestone} />}
            {shares}
          </TileGrid>
        )}
        {showsFrameworks && !loaded && (
          failed ? <Text color="secondary">Framework counts not available</Text> : <FrameworkRowsSkeleton access={access} />
        )}
        {showsFrameworks && loaded && active.length === 0 && !isRoleRestricted(access, "frameworks") && (
          <EmptyState variant="first-use" placement="region">
            No active framework. <Link href={views.frameworks.href} hasUnderline>Activate a framework</Link>
          </EmptyState>
        )}
      </ContentStack>
    </Region>
  );
}
