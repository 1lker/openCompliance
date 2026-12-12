import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { ApiError, type Overview, type WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import { readinessWords } from "../framework-packs/Readiness";
import { packKey, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { DateText } from "../ui/DateText";
import { DividerRows, InlineRow, Region, RowWithAction } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { DividerRowsSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckCounts } from "../WorkspaceOverview";
import { views } from "../workspace-nav";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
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
  if (remembered === 0) return <RegionSkeleton label={label} rows={isRoleRestricted(access, "frameworks") ? 1 : 3} />;
  return <DividerRowsSkeleton label={label} rows={remembered ?? 1} lines={1} />;
}

/** No check is recorded yet: checks come from a connected source, so connecting GitHub is the next step. */
function NoChecks({ access }: { access: WorkspaceAccess }) {
  return (
    <EmptyState
      isCompact
      headingLevel={3}
      title="No checks recorded yet"
      description="Checks appear here once a connected source records them."
      actions={isRoleRestricted(access, "github")
        ? undefined
        : <Link href={workspaceHref("github")} hasUnderline>Connect GitHub</Link>}
    />
  );
}

/**
 * One row per active framework: how ready it is, the percentage always with its count, linked to the framework.
 * With none active, activating one is the next step. A failed read is the page's one banner; these counts keep the
 * earlier result, or say they have none. While they load, the skeleton keeps as many rows as this device last saw,
 * so the work queue beneath does not move when they arrive; the first time, it keeps one.
 */
function FrameworkCounts({ access, active, failed, loaded }: { access: WorkspaceAccess; active: PackSummary[]; failed: boolean; loaded: boolean }) {
  if (!loaded) {
    return failed
      ? <Text color="secondary">Framework counts not available</Text>
      : <FrameworkRowsSkeleton access={access} />;
  }
  if (active.length === 0) {
    if (isRoleRestricted(access, "frameworks")) return null;
    return (
      <EmptyState
        isCompact
        headingLevel={3}
        title="No active framework"
        description="Activate a framework to see how ready you are for it."
        actions={<Link href={views.frameworks.href} hasUnderline>Activate a framework</Link>}
      />
    );
  }
  return (
    <DividerRows aria-label="Active frameworks">
      {active.map((pack) => {
        const figure = pack.readiness;
        const ready = figure && (
          <InlineRow>
            <Text color="secondary">Ready:</Text>
            <Link
              href={workspaceHref("frameworks", { pack: packKey(pack) })}
              color="inherit"
              label={`${pack.name} readiness: ${readinessWords(figure, "long")}`}
            >
              <Text hasTabularNumbers>{readinessWords(figure, "short")}</Text>
            </Link>
          </InlineRow>
        );
        return (
          <RowWithAction
            key={packKey(pack)}
            summary={<Mark kind="framework" id={pack.framework}><Text>{pack.name}</Text></Mark>}
            action={ready}
          />
        );
      })}
    </DividerRows>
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
  return (
    <Region
      title="Coverage"
      headingId={HEADING_ID}
      meta={metaLine([
        overview?.latestCheckedAt && <>Latest check · <DateText value={overview.latestCheckedAt} withTime /></>,
        failed && loaded && loadedAt && <LoadedAt label="Framework counts loaded" value={loadedAt} />,
      ])}
    >
      {overview && hasChecks ? <CheckCounts access={access} overview={overview} /> : <NoChecks access={access} />}
      {access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts") && !withdrawn
        && <FrameworkCounts access={access} active={active} failed={failed} loaded={loaded} />}
    </Region>
  );
}
