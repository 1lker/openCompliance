import { Icon, type IconColor, type IconName } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { Overview } from "./api";
import { checkSubjectText, SELF_REPORTED } from "./evidence/CheckSourceFacts";
import { evidenceHref } from "./overview-workflow/workflowState";
import { workspaceHref } from "./routes/paths";
import { DateText } from "./ui/DateText";
import { DividerRows, InlineFacts, ItemLines, MachineText, MetricTile, Region, RowWithAction, TileGrid } from "./ui/layout";
import { CheckResultBadge } from "./ui/status/CheckResultBadge";
import "./ui/icons";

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

type MetricSpec = {
  label: string;
  count: number;
  icon: IconName;
  tone: "total" | "failed" | "insufficient" | "passed";
  meta: string;
};

/** A count's icon carries the tone of a result worth stopping for; the others stay secondary. */
const METRIC_ICON_COLOR: Record<MetricSpec["tone"], IconColor> = {
  total: "secondary",
  failed: "error",
  insufficient: "warning",
  passed: "secondary",
};

function shareLabel(total: number) {
  return `of ${total} ${total === 1 ? "check" : "checks"}`;
}

function plural(count: number, one: string, many: string) {
  return `${count} ${count === 1 ? one : many}`;
}

/** Sources observed, each by its own noun. */
function sourcesLabel(repositoryCount: number, tenantCount: number) {
  const sources = [plural(repositoryCount, "repository", "repositories")];
  if (tenantCount > 0) sources.push(plural(tenantCount, "Google Workspace tenant", "Google Workspace tenants"));
  return `${sources.join(", ")} observed`;
}

export default function WorkspaceOverview({ overview }: { overview: Overview }) {
  const { total, passed, failed, insufficientEvidence, repositoryCount, tenantCount, latestCheckedAt } = overview;
  const metrics: MetricSpec[] = [
    {
      label: "Total checks",
      count: total,
      icon: "viewColumns",
      tone: "total",
      meta: sourcesLabel(repositoryCount, tenantCount),
    },
    {
      label: "Failed",
      count: failed,
      icon: "close",
      tone: "failed",
      meta: shareLabel(total),
    },
    {
      label: "Insufficient evidence",
      count: insufficientEvidence,
      icon: "warning",
      tone: "insufficient",
      meta: shareLabel(total),
    },
    {
      label: "Passed",
      count: passed,
      icon: "check",
      tone: "passed",
      meta: shareLabel(total),
    },
  ];

  return (
    <>
      <Region
        title="Check results"
        headingId="check-results-heading"
        meta={latestCheckedAt && <>Latest observation · <CheckTimestamp value={latestCheckedAt} /></>}
      >
        <TileGrid>
          {metrics.map(({ label, count, icon, tone, meta }) => (
            <MetricTile
              key={label}
              icon={<Icon icon={icon} size="sm" color={METRIC_ICON_COLOR[tone]} />}
              label={label}
              value={count}
              meta={meta}
            />
          ))}
        </TileGrid>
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
      actions={<Link href={workspaceHref("evidence")} hasUnderline>View all checks</Link>}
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
