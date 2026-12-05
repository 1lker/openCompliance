import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect } from "react";
import { ApiError, type Overview, type WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import { packKey, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import { Region } from "../ui/Region";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { LoadedAt, metaLine, useHomeRead } from "./homeReads";

const HEADING_ID = "home-counts-heading";

function plural(count: number, one: string, many: string) {
  return count === 1 ? one : many;
}

/** One count with its total. */
function CountText({ count, total, noun }: { count: number; total: number; noun: string }) {
  return <Text type="body" hasTabularNumbers>{`${count} of ${total} ${noun}`}</Text>;
}

type ResultCount = { result: CheckResult; count: number };

/** A result worth stopping for is a badge only while its count is above zero; every other result is its word. */
function ResultLabel({ result, count }: ResultCount) {
  if (count > 0 && (result === "failed" || result === "insufficient_evidence")) return <CheckResultBadge result={result} />;
  return <Text type="body" color="secondary">{resultWords[result]}</Text>;
}

const resultWords: Record<CheckResult, string> = {
  failed: "Failed",
  insufficient_evidence: "Insufficient evidence",
  passed: "Passed",
  not_applicable: "Not applicable",
  not_run: "Not run",
};

/**
 * One line of check results as counts, each with the total it is part of. The checks are listed by
 * Recent checks below, which links to all of them; no list filters them by result yet.
 */
function CheckCounts({ overview }: { overview: Overview }) {
  const { total, failed, insufficientEvidence, passed } = overview;
  const notApplicable = total - failed - insufficientEvidence - passed;
  const counts: ResultCount[] = [
    { result: "failed", count: failed },
    { result: "insufficient_evidence", count: insufficientEvidence },
    { result: "passed", count: passed },
    ...(notApplicable > 0 ? [{ result: "not_applicable" as const, count: notApplicable }] : []),
  ];
  const noun = plural(total, "check", "checks");
  const narrow = useIsNarrow();
  const items = counts.map(({ result, count }) => (
    <HStack as="span" key={result} gap={1.5} vAlign="center">
      <ResultLabel result={result} count={count} />
      <CountText count={count} total={total} noun={noun} />
    </HStack>
  ));
  // Below 640 px the counts stack, one per line, rather than wrapping around their separators.
  if (narrow) return <VStack as="p" gap={1} aria-label="Check results">{items}</VStack>;
  return (
    <HStack as="p" gap={3} vAlign="center" wrap="wrap" aria-label="Check results">
      {items.map((item, index) => (
        <Fragment key={item.key}>
          {index > 0 && <Text type="body" color="secondary" aria-hidden>·</Text>}
          {item}
        </Fragment>
      ))}
    </HStack>
  );
}

/**
 * One line per active framework: how many of its requirements have a control, linked to its gaps.
 * A failed read is the page's one banner; these counts keep the earlier result, or say they have none.
 */
function FrameworkCounts({ active, failed }: { active: PackSummary[]; failed: boolean }) {
  const narrow = useIsNarrow();
  if (active.length === 0) {
    return failed ? <Text type="body" color="secondary">Framework counts not available</Text> : null;
  }
  return (
    <VStack as="ul" gap={1} aria-label="Active frameworks">
      {active.map((pack) => {
        const mark = <Mark kind="framework" id={pack.framework}><Text type="body">{pack.name}</Text></Mark>;
        const mapped = (
          <HStack as="span" gap={1.5} vAlign="center" wrap="wrap">
            <Text type="body" color="secondary">Requirements with a control:</Text>
            <Link href={workspaceHref("frameworks", { pack: packKey(pack) })} hasUnderline
              label={`${pack.name} requirements with a control: ${pack.mappedRequirementCount} of ${pack.requirementCount}`}>
              <Text type="body" hasTabularNumbers>{`${pack.mappedRequirementCount} of ${pack.requirementCount}`}</Text>
            </Link>
          </HStack>
        );
        return narrow ? (
          <VStack as="li" key={packKey(pack)} gap={0.5}>{mark}{mapped}</VStack>
        ) : (
          <HStack as="li" key={packKey(pack)} gap={1.5} vAlign="center" wrap="wrap">
            {mark}
            <Text type="body" color="secondary" aria-hidden>·</Text>
            {mapped}
          </HStack>
        );
      })}
    </VStack>
  );
}

/**
 * The framework counts' read. Only a refused session asks the workspace to check it again; a scope that offers no
 * packs, or an answer that is not a list of packs, takes these counts away and leaves the rest of Home alone.
 */
function useFrameworkCounts(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const packs = useQuery({ ...packsQuery(access), enabled: access.workspaceId !== "demo" });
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
  useHomeRead("counts", { failed, hasResult: active.length > 0, retry });
  return { active, failed, withdrawn, loadedAt: packs.dataUpdatedAt ? new Date(packs.dataUpdatedAt).toISOString() : undefined };
}

/** Coverage as counts with their totals: check results, then each active framework. No percentages and no stage cards. */
export default function HomeCounts({ access, overview, onAccessChange }: {
  access: WorkspaceAccess;
  overview: Overview | undefined;
  onAccessChange: (error?: ApiError) => void;
}) {
  const hasChecks = Boolean(overview && overview.total > 0);
  const { active, failed, withdrawn, loadedAt } = useFrameworkCounts(access, onAccessChange);
  return (
    <Region
      title="Coverage"
      headingId={HEADING_ID}
      meta={metaLine([
        overview?.latestCheckedAt && <>Latest check · <DateText value={overview.latestCheckedAt} withTime /></>,
        failed && active.length > 0 && loadedAt && <LoadedAt label="Framework counts loaded" value={loadedAt} />,
      ])}
    >
      <VStack gap={2}>
        {overview && hasChecks
          ? <CheckCounts overview={overview} />
          : <Text type="body" color="secondary">No checks recorded yet.</Text>}
        {!withdrawn && <FrameworkCounts active={active} failed={failed} />}
      </VStack>
    </Region>
  );
}
