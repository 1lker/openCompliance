import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useEffect } from "react";
import { ApiError, type Overview, type WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import { packKey } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import { Region } from "../ui/Region";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";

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
 * The demo workspace has no framework packs, so it reads none.
 */
function FrameworkCounts({ access, onAccessChange }: { access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void }) {
  const packs = useQuery({ ...packsQuery(access), enabled: access.workspaceId !== "demo" });
  const narrow = useIsNarrow();
  // Only a refused session asks the workspace to check it again. A scope that offers no packs, or an
  // answer that is not a list of packs, takes these counts away and leaves the rest of Home alone.
  const refused = packs.error instanceof ApiError && (packs.error.status === 401 || packs.error.status === 403)
    ? packs.error
    : undefined;
  useEffect(() => {
    if (refused) onAccessChange(refused);
  }, [refused, onAccessChange]);
  if (packs.error && isScopeFailure(packs.error)) return null;
  const active = packs.data?.filter((pack) => pack.active) ?? [];
  // A failed read keeps the counts last read, under the shared refresh warning with their load time.
  const retry = <Button label="Retry" variant="secondary" onClick={() => void packs.refetch()} />;
  const failure = packs.isError && (active.length > 0 ? (
    <Banner status="warning" role="status" title="Framework counts could not be refreshed"
      description={<>Showing results loaded at <DateText value={new Date(packs.dataUpdatedAt).toISOString()} withTime />.</>}
      endContent={retry} />
  ) : (
    <Banner status="error" role="alert" title="Could not load framework counts" endContent={retry} />
  ));
  if (active.length === 0) return failure || null;
  return (
    <>
      {failure}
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
    </>
  );
}

/** Coverage as counts with their totals: check results, then each active framework. No percentages and no stage cards. */
export default function HomeCounts({ access, overview, onAccessChange }: {
  access: WorkspaceAccess;
  overview: Overview | undefined;
  onAccessChange: (error?: ApiError) => void;
}) {
  const hasChecks = Boolean(overview && overview.total > 0);
  return (
    <Region
      title="Coverage"
      headingId={HEADING_ID}
      meta={overview?.latestCheckedAt ? <>Latest check · <DateText value={overview.latestCheckedAt} withTime /></> : undefined}
    >
      <VStack gap={2}>
        {overview && hasChecks
          ? <CheckCounts overview={overview} />
          : <Text type="body" color="secondary">No checks recorded yet.</Text>}
        <FrameworkCounts access={access} onAccessChange={onAccessChange} />
      </VStack>
    </Region>
  );
}
