import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, type ReactNode } from "react";
import { ApiError, type NextAuditMilestone, type Overview, type WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import { readinessWords } from "../framework-packs/Readiness";
import { packKey, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { DateText } from "../ui/DateText";
import { ContentStack, EmptyState, Region, StatTile, TileGrid } from "../ui/layout";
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
 * The placeholder while the packs load: as many framework rows as this device last saw, one the first time, and three
 * bars where it saw the empty state, as the queue and Recent activity reserve.
 */
function FrameworkRowsSkeleton({ access }: { access: WorkspaceAccess }) {
  const label = "Loading active frameworks";
  const remembered = rememberedFrameworkRows(access);
  if (remembered === 0) return <RegionSkeleton label={label} rows={1} />;
  return <RegionSkeleton label={label} rows={3} />;
}

/** No check is recorded yet: checks come from a connected source, so connecting GitHub is the next step. */
function NoChecks({ access }: { access: WorkspaceAccess }) {
  return (
    <EmptyState variant="first-use" placement="region">
      No checks recorded yet.{!isRoleRestricted(access, "github") && <> <Link href={workspaceHref("github")} hasUnderline>Connect GitHub</Link></>}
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
      progress={{ label: "Ready", value: figure.met, max: Math.max(figure.applicable, 1) }}
      facts={[
        <Text key="percent" type="supporting" color="secondary" hasTabularNumbers>{`${figure.percent}%`}</Text>,
        <Text key="count" type="supporting" color="secondary" hasTabularNumbers>{`${figure.met} of ${figure.applicable}`}</Text>,
      ]}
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
        {overview && hasChecks ? <CheckCounts access={access} overview={overview} /> : <NoChecks access={access} />}
        {showsFrameworks ? (
          <FrameworkCounts access={access} active={active} failed={failed} loaded={loaded} extra={nextAudit} />
        ) : nextAudit && <TileGrid maxColumns={3} aria-label="Readiness">{nextAudit}</TileGrid>}
      </ContentStack>
    </Region>
  );
}
