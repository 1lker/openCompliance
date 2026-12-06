import { Icon, type IconColor, type IconName } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Overview } from "./api";
import { checkSubjectText, SELF_REPORTED } from "./evidence/CheckSourceFacts";
import { evidenceHref } from "./overview-workflow/workflowState";
import { DateText } from "./ui/DateText";
import { PageHeaderDescription } from "./ui/PageHeader";
import { Panel } from "./ui/Panel";
import { Region } from "./ui/Region";
import { CheckResultBadge } from "./ui/status/CheckResultBadge";
import "./ui/icons";
import "./workspace-overview.css";
import { workspaceHref } from "./routes/paths";

export { evidenceHref };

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
    <VStack gap={6} className="workspace-overview">
      <PageHeaderDescription>
        Recorded check results and recent checks for this workspace.
      </PageHeaderDescription>
      <Region
        title="Check results"
        headingId="check-results-heading"
        meta={latestCheckedAt && <>Latest observation · <CheckTimestamp value={latestCheckedAt} /></>}
      >
        <Panel as="dl" layout="columns" className="overview-metrics">
          {metrics.map(({ label, count, icon, tone, meta }) => (
            <div
              className={`overview-metric overview-metric-${tone}`}
              data-nonzero={count > 0 ? "true" : undefined}
              key={label}
            >
              <dt className="overview-metric-term">
                <Icon icon={icon} size="sm" color={METRIC_ICON_COLOR[tone]} />
                <Text type="label" color="secondary" className="overview-metric-label">
                  {label}
                </Text>
              </dt>
              <dd className="overview-metric-value">
                <Text type="large" hasTabularNumbers className="overview-metric-count">
                  {count}
                </Text>
              </dd>
              <dd className="overview-metric-meta">
                <Text type="supporting" color="secondary" hasTabularNumbers>
                  {meta}
                </Text>
              </dd>
            </div>
          ))}
        </Panel>
      </Region>

      <RecentChecks overview={overview} />
    </VStack>
  );
}

/** The latest checks, newest first, each linked to its record on Evidence. */
export function RecentChecks({ overview }: { overview: Overview }) {
  const { total, recentChecks } = overview;
  return (
    <Region
      title="Recent checks"
      headingId="recent-checks-heading"
      className="overview-ledger-region"
      meta={`Showing ${recentChecks.length} of ${total}`}
      actions={<Link href={workspaceHref("evidence")} hasUnderline>View all checks</Link>}
    >
      <Panel as="ul" layout="rows" className="overview-ledger">
        <li className="overview-ledger-header" aria-hidden="true">
          <Text type="supporting" color="secondary">Check &amp; source</Text>
          <Text type="supporting" color="secondary">Checked</Text>
          <Text type="supporting" color="secondary" className="overview-ledger-header-end">Outcome</Text>
        </li>
        {recentChecks.map((check) => (
          <li key={check.id} className="overview-ledger-row">
            <div className="overview-ledger-primary">
              <Link
                href={evidenceHref(check.id)}
                label={check.selfReported ? `${check.title} ${check.repository} ${SELF_REPORTED}` : `${check.title} ${check.repository}`}
                hasUnderline
                className="overview-ledger-link"
              >
                {check.title}
              </Link>
              <Text
                type="supporting"
                color="secondary"
                className={!check.selfReported && check.provider === "github" ? "overview-identifier" : undefined}
              >
                <bdi>{checkSubjectText(check)}</bdi>
              </Text>
            </div>
            <div className="overview-ledger-time">
              <Text type="supporting" color="secondary" hasTabularNumbers>
                <CheckTimestamp value={check.checkedAt} />
              </Text>
            </div>
            <div className="overview-ledger-outcome">
              <CheckResultBadge result={check.status} />
            </div>
          </li>
        ))}
      </Panel>
    </Region>
  );
}
