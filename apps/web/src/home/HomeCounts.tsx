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
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import { Region } from "../ui/Region";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { views } from "../workspace-nav";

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

/** One line of check results as counts, each with the total it is part of, and where the checks are listed. */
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
  return (
    <HStack as="p" gap={3} vAlign="center" wrap="wrap" aria-label="Check results">
      {counts.map(({ result, count }, index) => (
        <Fragment key={result}>
          {index > 0 && <Text type="body" color="secondary" aria-hidden>·</Text>}
          <HStack as="span" gap={1.5} vAlign="center">
            <ResultLabel result={result} count={count} />
            <CountText count={count} total={total} noun={noun} />
          </HStack>
        </Fragment>
      ))}
      <Link href={views.evidence.href} hasUnderline>View all checks</Link>
    </HStack>
  );
}

/**
 * One line per active framework: how many of its requirements have a control, linked to its gaps.
 * The demo workspace has no framework packs, so it reads none.
 */
function FrameworkCounts({ access, onAccessChange }: { access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void }) {
  const packs = useQuery({ ...packsQuery(access), enabled: access.workspaceId !== "demo" });
  const scopeFailure = packs.error && isScopeFailure(packs.error) ? packs.error : undefined;
  useEffect(() => {
    if (scopeFailure) onAccessChange(scopeFailure instanceof ApiError ? scopeFailure : undefined);
  }, [scopeFailure, onAccessChange]);
  if (scopeFailure) return null;
  // A failed read keeps the counts last read, under the shared failure banner.
  const failure = packs.isError && (
    <Banner status="error" role="alert" title="Could not load framework counts"
      endContent={<Button label="Retry" variant="secondary" onClick={() => void packs.refetch()} />} />
  );
  const active = packs.data?.filter((pack) => pack.active) ?? [];
  if (active.length === 0) return failure || null;
  return (
    <>
      {failure}
      <VStack as="ul" gap={1} aria-label="Active frameworks">
        {active.map((pack) => (
          <HStack as="li" key={packKey(pack)} gap={1.5} vAlign="center" wrap="wrap">
            <Mark kind="framework" id={pack.framework}><Text type="body">{pack.name}</Text></Mark>
            <Text type="body" color="secondary" aria-hidden>·</Text>
            <Text type="body" color="secondary">Requirements with a control:</Text>
            <Link href={workspaceHref("frameworks", { pack: packKey(pack) })} hasUnderline
              label={`${pack.name} requirements with a control: ${pack.mappedRequirementCount} of ${pack.requirementCount}`}>
              <Text type="body" hasTabularNumbers>{`${pack.mappedRequirementCount} of ${pack.requirementCount}`}</Text>
            </Link>
          </HStack>
        ))}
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
