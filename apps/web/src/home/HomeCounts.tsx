import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { Fragment, type ReactNode } from "react";
import type { Overview, WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import { packKey } from "../framework-packs/transport";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Region } from "../ui/Region";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { views } from "../workspace-nav";
import { reachesSection } from "../workspace-session/capabilities";

const HEADING_ID = "home-counts-heading";

function plural(count: number, one: string, many: string) {
  return count === 1 ? one : many;
}

/** One count with its total, linked to where the counted records are listed. */
function CountLink({ href, label, count, total, noun }: {
  href: string;
  label: ReactNode;
  count: number;
  total: number;
  /** What is counted, when the label does not already say it. */
  noun?: string;
}) {
  return (
    <HStack as="span" gap={1.5} vAlign="center">
      {label}
      <Link href={href} hasUnderline>
        <Text type="body" hasTabularNumbers>{noun ? `${count} of ${total} ${noun}` : `${count} of ${total}`}</Text>
      </Link>
    </HStack>
  );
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

/** One line of check results as counts, each with the total it is part of. */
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
          <CountLink href={views.evidence.href} label={<ResultLabel result={result} count={count} />} count={count} total={total} noun={noun} />
        </Fragment>
      ))}
    </HStack>
  );
}

/** One line per active framework: how many of its requirements have a control, linked to its gaps. */
function FrameworkCounts({ access }: { access: WorkspaceAccess }) {
  const packs = useQuery(packsQuery(access));
  const active = packs.data?.filter((pack) => pack.active) ?? [];
  if (active.length === 0) return null;
  return (
    <VStack as="ul" gap={1} aria-label="Active frameworks">
      {active.map((pack) => (
        <HStack as="li" key={packKey(pack)} gap={1.5} vAlign="center" wrap="wrap">
          <Text type="body">{pack.name}</Text>
          <Text type="body" color="secondary" aria-hidden>·</Text>
          <CountLink
            href={workspaceHref("frameworks", { pack: packKey(pack) })}
            label={<Text type="body" color="secondary">Requirements with a control:</Text>}
            count={pack.mappedRequirementCount}
            total={pack.requirementCount}
          />
        </HStack>
      ))}
    </VStack>
  );
}

/** Coverage as counts with their totals: check results, then each active framework. No percentages and no stage cards. */
export default function HomeCounts({ access, overview }: { access: WorkspaceAccess; overview: Overview | undefined }) {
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
        {reachesSection(access, "frameworkCounts") && <FrameworkCounts access={access} />}
      </VStack>
    </Region>
  );
}
