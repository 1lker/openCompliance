import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { CheckStatus, Overview, WorkspaceAccess } from "./api";
import { checkSubjectText, SELF_REPORTED } from "./evidence/CheckSourceFacts";
import { evidenceHref } from "./overview-workflow/workflowState";
import { workspaceHref } from "./routes/paths";
import { DateText } from "./ui/DateText";
import { checkResultHistory } from "./home/previewFixtures";
import { DividerRows, InlineFacts, ItemLines, MachineText, Region, RowWithAction, StatCard, StatTile, TileGrid } from "./ui/layout";
import { CheckResultBadge } from "./ui/status/CheckResultBadge";
import { isRoleRestricted } from "./workspace-session/selectors";
import "./ui/icons";
import { ActionLink } from "./ui/layout/ActionLink";

export { evidenceHref };

export const OVERVIEW_DESCRIPTION = "Recorded check results and recent checks for this workspace.";

export function CalendarDate({ value }: { value: string }) {
  return <DateText value={value} />;
}

/**
 * A recorded moment in the product's one format, to the minute and always in
 * UTC: "4 Dec 2026, 06:00 UTC". The full recorded value stays in the `<time>`
 * element's `dateTime`.
 */
export function CheckTimestamp({ value }: { value: string }) {
  return <DateText value={value} withTime />;
}

function plural(count: number, one: string, many: string) {
  return count === 1 ? one : many;
}

/** One count with its total. */
function CountText({ count, total, noun }: { count: number; total: number; noun: string }) {
  return <Text hasTabularNumbers>{`${count} of ${total} ${noun}`}</Text>;
}

type ResultCount = { result: CheckStatus; count: number };

/** Check results render through `CheckResultBadge` while their count is above zero; zero counts stay plain words. */
function ResultLabel({ result, count }: ResultCount) {
  if (count > 0) return <CheckResultBadge result={result} />;
  return <Text color="secondary">{resultWords[result]}</Text>;
}

const resultWords: Record<CheckStatus, string> = {
  failed: "Failed",
  insufficient_evidence: "Insufficient evidence",
  passed: "Passed",
  not_applicable: "Not applicable",
};

/** Check results as stat tiles, each with the total it is part of; the whole tile opens the Evidence list filtered to that result. */
export function CheckCounts({ access, overview, withTrend = false }: {
  access?: WorkspaceAccess | null;
  overview: Overview;
  /** PREVIEW: draw each result as a `StatCard` with its change over 7 days and an 8-week sparkline (sample history). */
  withTrend?: boolean;
}) {
  const { total, failed, insufficientEvidence, passed } = overview;
  const notApplicable = Math.max(0, total - failed - insufficientEvidence - passed);
  const counts: ResultCount[] = [
    { result: "failed", count: failed },
    { result: "insufficient_evidence", count: insufficientEvidence },
    { result: "passed", count: passed },
    ...(notApplicable > 0 ? [{ result: "not_applicable" as const, count: notApplicable }] : []),
  ];
  const noun = plural(total, "check", "checks");
  const canOpenEvidence = !access || !isRoleRestricted(access, "evidence");
  return (
    <TileGrid maxColumns={counts.length === 3 ? 3 : 4} aria-label="Check results">
      {counts.map(({ result, count }) => {
        const label = <ResultLabel result={result} count={count} />;
        if (withTrend) {
          const history = checkResultHistory(result, count);
          const link = canOpenEvidence
            ? { href: workspaceHref("evidence", { result }), linkLabel: `${resultWords[result]}: ${count} of ${total} ${noun}` }
            : {};
          return (
            <StatCard
              key={result}
              {...link}
              label={label}
              value={count}
              unit={`of ${total} ${noun}`}
              delta={{ change: count - (history.at(-2) ?? count), period: "vs 7 days ago", goodWhen: result === "passed" ? "up" : "down" }}
              trend={history}
              trendMax={total}
              trendLabel={`${resultWords[result]}, last 8 weeks: ${history.join(", ")}`}
            />
          );
        }
        const value = <CountText count={count} total={total} noun={noun} />;
        return canOpenEvidence ? (
          <StatTile
            key={result}
            label={label}
            value={value}
            href={workspaceHref("evidence", { result })}
            linkLabel={`${resultWords[result]}: ${count} of ${total} ${noun}`}
          />
        ) : (
          <StatTile key={result} label={label} value={value} />
        );
      })}
    </TileGrid>
  );
}

export default function WorkspaceOverview({ overview }: { overview: Overview }) {
  const { latestCheckedAt } = overview;

  return (
    <>
      <Region
        title="Check results"
        headingId="check-results-heading"
        meta={latestCheckedAt && <>Latest observation · <CheckTimestamp value={latestCheckedAt} /></>}
      >
        <CheckCounts access={overview.access} overview={overview} />
      </Region>

      <RecentChecks overview={overview} />
    </>
  );
}

/** The latest checks, newest first, each linked to its record on Evidence. */
export function RecentChecks({ overview }: { overview: Overview }) {
  const { total, recentChecks } = overview;
  return (
    <Region
      title="Recent checks"
      headingId="recent-checks-heading"
      meta={`Showing ${recentChecks.length} of ${total}`}
      actions={<ActionLink href={workspaceHref("evidence")} label="View all checks" />}
    >
      <DividerRows as="ul" kind="log">
        {recentChecks.map((check) => {
          const subject = !check.selfReported && check.provider === "github"
            ? <MachineText type="supporting" color="secondary"><bdi>{checkSubjectText(check)}</bdi></MachineText>
            : <Text type="supporting" color="secondary"><bdi>{checkSubjectText(check)}</bdi></Text>;
          return (
            <RowWithAction
              key={check.id}
              summary={(
                <ItemLines
                  lead={(
                    <Link
                      href={evidenceHref(check.id)}
                      label={check.selfReported
                        ? `${check.title} ${check.repository} ${SELF_REPORTED}`
                        : `${check.title} ${check.repository}`}
                      hasUnderline
                    >
                      {check.title}
                    </Link>
                  )}
                  supporting={(
                    <InlineFacts
                      items={[
                        subject,
                        <Text key="time" type="supporting" color="secondary" hasTabularNumbers>
                          <CheckTimestamp value={check.checkedAt} />
                        </Text>,
                      ]}
                    />
                  )}
                />
              )}
              action={<CheckResultBadge result={check.status} />}
            />
          );
        })}
      </DividerRows>
    </Region>
  );
}
