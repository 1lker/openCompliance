import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { ApiError, type CheckStatus, type Overview, type WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import { readinessWords } from "../framework-packs/Readiness";
import { packKey, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { DividerRows, InlineRow, Region, RowWithAction, Tile, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { views } from "../workspace-nav";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { LoadedAt, metaLine, useHomeRead } from "./homeReads";

const HEADING_ID = "home-counts-heading";

function plural(count: number, one: string, many: string) {
  return count === 1 ? one : many;
}

/** One count with its total. */
function CountText({ count, total, noun }: { count: number; total: number; noun: string }) {
  return <Text hasTabularNumbers>{`${count} of ${total} ${noun}`}</Text>;
}

type ResultCount = { result: CheckStatus; count: number };

/** A result worth stopping for is a badge only while its count is above zero; every other result is its word. */
function ResultLabel({ result, count }: ResultCount) {
  if (count > 0 && (result === "failed" || result === "insufficient_evidence")) return <CheckResultBadge result={result} />;
  return <Text color="secondary">{resultWords[result]}</Text>;
}

const resultWords: Record<CheckStatus, string> = {
  failed: "Failed",
  insufficient_evidence: "Insufficient evidence",
  passed: "Passed",
  not_applicable: "Not applicable",
};

/** Check results as count tiles, each with the total it is part of, linking to the Evidence list filtered to that result. */
function CheckCounts({ access, overview }: { access: WorkspaceAccess; overview: Overview }) {
  const { total, failed, insufficientEvidence, passed } = overview;
  const notApplicable = total - failed - insufficientEvidence - passed;
  const counts: ResultCount[] = [
    { result: "failed", count: failed },
    { result: "insufficient_evidence", count: insufficientEvidence },
    { result: "passed", count: passed },
    ...(notApplicable > 0 ? [{ result: "not_applicable" as const, count: notApplicable }] : []),
  ];
  const noun = plural(total, "check", "checks");
  const canOpenEvidence = !isRoleRestricted(access, "evidence");
  return (
    <TileGrid maxColumns={counts.length === 3 ? 3 : 4} aria-label="Check results">
      {counts.map(({ result, count }) => (
        <Tile key={result}>
          <ResultLabel result={result} count={count} />
          {canOpenEvidence ? (
            <Link
              href={workspaceHref("evidence", { result })}
              hasUnderline
              label={`${resultWords[result]}: ${count} of ${total} ${noun}`}
            >
              <CountText count={count} total={total} noun={noun} />
            </Link>
          ) : (
            <CountText count={count} total={total} noun={noun} />
          )}
        </Tile>
      ))}
    </TileGrid>
  );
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
 * earlier result, or say they have none.
 */
function FrameworkCounts({ access, active, failed, loaded }: { access: WorkspaceAccess; active: PackSummary[]; failed: boolean; loaded: boolean }) {
  if (!loaded) {
    return failed
      ? <Text color="secondary">Framework counts not available</Text>
      : <RegionSkeleton label="Loading active frameworks" rows={1} />;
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
              hasUnderline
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
