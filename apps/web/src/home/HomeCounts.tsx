import { Link } from "@astryxdesign/core/Link";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { ApiError, type NextAuditMilestone, type Overview, type WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import { readinessFigureFacts, readinessWords } from "../framework-packs/Readiness";
import { packKey, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { DateText } from "../ui/DateText";
import { AreaTrend } from "../ui/charts";
import { ContentStack, EmptyState, HeroStatCard, Region, StatCard, StatTile, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckCounts } from "../WorkspaceOverview";
import { views } from "../workspace-nav";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { milestoneDate } from "./homeDescription";
import { HOME_PREVIEW_LIMIT, LoadedAt, metaLine, useHomeRead } from "./homeReads";
import { checkResultHistory, readyToAuditHistory, TREND_PERIODS, type TrendPeriod } from "./previewFixtures";
import { readyToAuditCount } from "./SetupChecklist";
import { setupChecklistQuery } from "./setupChecklist";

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
      {active.map((pack) => <FrameworkTile key={packKey(pack)} pack={pack} />)}
      {extra}
    </TileGrid>
  );
}

/** One active framework as a stat tile: its mark and name, the readiness bar, the percentage with its count; the tile opens the framework. */
function FrameworkTile({ pack }: { pack: PackSummary }) {
  const figure = pack.readiness;
  const label = <Mark kind="framework" id={pack.framework}><Text>{pack.name}</Text></Mark>;
  const link = { href: workspaceHref("frameworks", { pack: packKey(pack) }) };
  if (!figure || figure.percent === null || figure.percent === undefined) {
    const words = figure ? readinessWords(figure, "short") : "No requirement applies";
    return <StatTile {...link} linkLabel={`${pack.name} readiness: ${words}`} label={label} value={<Text color="secondary">{words}</Text>} />;
  }
  return (
    <StatTile
      {...link}
      linkLabel={`${pack.name} readiness: ${readinessWords(figure, "long")}`}
      label={label}
      progress={{ label: "Readiness", value: figure.met, max: Math.max(figure.applicable, 1) }}
      facts={readinessFigureFacts(figure)}
    />
  );
}

/** The next date of an open audit engagement as a stat tile; the tile opens the engagement when the member may. */
function NextAuditTile({ access, milestone }: { access: WorkspaceAccess; milestone: NextAuditMilestone }) {
  const title = milestone.engagementTitle.trim();
  const when = milestoneDate(milestone);
  const tile = {
    label: <Text type="supporting" color="secondary">Next audit</Text>,
    value: <Text>{title}</Text>,
    facts: [<Text key="when" type="supporting" color="secondary">{when}</Text>] as const,
  };
  if (isRoleRestricted(access, "engagements")) return <StatTile {...tile} />;
  return (
    <StatTile
      {...tile}
      href={workspaceHref("engagements", { engagement: milestone.engagementId })}
      linkLabel={`Next audit: ${title}, ${when}`}
    />
  );
}

/**
 * PREVIEW (catalog 05, 04): the highlighted card that leads Coverage. Today's stages come from the setup checklist's
 * read (the same query the checklist below uses); the history behind the trend and the delta is sample data
 * (`previewFixtures.ts`) until the API keeps one.
 */
function ReadyToAuditHero({ access }: { access: WorkspaceAccess }) {
  const checklist = useQuery(setupChecklistQuery(access));
  const [period, setPeriod] = useState<TrendPeriod>("12m");
  if (!checklist.data) return null;
  const { done, total } = readyToAuditCount(checklist.data);
  const history = readyToAuditHistory(done, period);
  const change = done - (history[0]?.value ?? done);
  const since = TREND_PERIODS.find((entry) => entry.value === period)?.since ?? "";
  return (
    <HeroStatCard
      label={<Text color="secondary">Ready to audit</Text>}
      value={`${done} of ${total}`}
      unit="stages done"
      delta={{ change, unit: Math.abs(change) === 1 ? "stage" : "stages", period: since, goodWhen: "up" }}
      actions={(
        <SegmentedControl label="Trend period" size="sm" value={period} onChange={(value) => setPeriod(value as TrendPeriod)}>
          {TREND_PERIODS.map((entry) => <SegmentedControlItem key={entry.value} value={entry.value} label={entry.label} />)}
        </SegmentedControl>
      )}
    >
      <AreaTrend
        points={history}
        max={total}
        label={`Stages done, last ${TREND_PERIODS.find((entry) => entry.value === period)?.label}`}
        formatValue={(value) => `${value} of ${total} stages done`}
      />
    </HeroStatCard>
  );
}

/** PREVIEW (catalog 03): the ring variant: checks passing of all checks, with the rest named beside it. */
function ChecksPassingCard({ access, overview }: { access: WorkspaceAccess; overview: Overview }) {
  const { total, passed, failed, insufficientEvidence } = overview;
  const history = checkResultHistory("passed", passed);
  const rest = [
    failed > 0 && `${failed} failed`,
    insufficientEvidence > 0 && `${insufficientEvidence} insufficient evidence`,
  ].filter((fact): fact is string => Boolean(fact));
  const link = isRoleRestricted(access, "evidence")
    ? {}
    : { href: workspaceHref("evidence", { result: "passed" }), linkLabel: `Checks passing: ${passed} of ${total}` };
  return (
    <StatCard
      variant="ring"
      {...link}
      label={<Text color="secondary">Checks passing</Text>}
      ring={{ value: passed, max: total, centre: `${passed} of ${total}`, caption: "passing", label: `Checks passing: ${passed} of ${total}` }}
      context={rest.length > 0
        ? rest.map((fact) => <Text key={fact} color="secondary">{fact}</Text>)
        : <Text color="secondary">Every check passes</Text>}
      delta={{ change: passed - (history.at(-2) ?? passed), period: "vs 7 days ago", goodWhen: "up" }}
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
        {reachesSection(access, "setupChecklist") && access.workspaceId !== "demo" && (
          <TileGrid maxColumns={3} aria-label="Readiness at a glance">
            <ReadyToAuditHero access={access} />
            {overview && hasChecks && <ChecksPassingCard access={access} overview={overview} />}
          </TileGrid>
        )}
        {overview && hasChecks ? <CheckCounts access={access} overview={overview} withTrend /> : <NoChecks access={access} />}
        {showsFrameworks ? (
          <FrameworkCounts access={access} active={active} failed={failed} loaded={loaded} extra={nextAudit} />
        ) : nextAudit && <TileGrid maxColumns={3} aria-label="Readiness">{nextAudit}</TileGrid>}
      </ContentStack>
    </Region>
  );
}
