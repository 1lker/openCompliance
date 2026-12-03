import { Badge } from "@astryxdesign/core/Badge";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { CheckStatus, Overview } from "./api";
import { evidenceHref } from "./overview-workflow/workflowState";
import "./ui/icons";
import "./workspace-overview.css";

export { evidenceHref };

const results: Record<
  CheckStatus,
  {
    label: string;
    icon: IconName | `oc:${string}`;
    variant: "neutral" | "error" | "warning";
    tone: "passed" | "failed" | "insufficient";
  }
> = {
  passed: { label: "Passed", icon: "check", variant: "neutral", tone: "passed" },
  failed: { label: "Failed", icon: "close", variant: "error", tone: "failed" },
  not_applicable: { label: "Not applicable", icon: "oc:notApplicable", variant: "neutral", tone: "passed" },
  insufficient_evidence: {
    label: "Insufficient evidence",
    icon: "warning",
    variant: "warning",
    tone: "insufficient",
  },
};

const fullDateFormatter = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
  timeZone: "UTC",
  timeZoneName: "short",
});

const compactDateFormatter = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
  timeZone: "UTC",
  timeZoneName: "short",
});

const calendarDateFormatter = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});

/** A calendar date recorded as YYYY-MM-DD, as text: "3 Dec 2026". */
export function formatCalendarDate(value: string): string {
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isNaN(date.getTime()) ? value : calendarDateFormatter.format(date);
}

export function CalendarDate({ value }: { value: string }) {
  return <time dateTime={value}>{formatCalendarDate(value)}</time>;
}

export function CheckTimestamp({ value, compact = false }: { value: string; compact?: boolean }) {
  const date = new Date(value);
  if (compact) {
    return (
      <time dateTime={value} className="check-timestamp">
        {compactDateFormatter.format(date)}
      </time>
    );
  }
  const fraction = value.match(/\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1];
  const text = fraction
    ? fullDateFormatter
        .formatToParts(date)
        .map((part) => (part.type === "second" ? `${part.value}.${fraction}` : part.value))
        .join("")
    : fullDateFormatter.format(date);

  return (
    <time dateTime={value} className="check-timestamp">
      {text}
    </time>
  );
}

export function CheckResult({ status }: { status: CheckStatus }) {
  const { label, icon, variant, tone } = results[status];
  return (
    <Badge
      className={`result-badge result-badge-${tone}`}
      variant={variant}
      icon={<Icon icon={icon} />}
      label={<span className="result-label">{label}</span>}
    />
  );
}

type MetricSpec = {
  label: string;
  count: number;
  icon: IconName;
  tone: "total" | "failed" | "insufficient" | "passed";
  meta: string;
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
  const { total, passed, failed, insufficientEvidence, repositoryCount, tenantCount, latestCheckedAt, recentChecks } =
    overview;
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
    <VStack gap={5} className="workspace-overview">
      <VStack as="section" gap={2} aria-labelledby="check-results-heading">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
          <Heading level={2} id="check-results-heading">
            Check results
          </Heading>
          {latestCheckedAt && (
            <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
              Latest observation · <CheckTimestamp value={latestCheckedAt} compact />
            </Text>
          )}
        </HStack>

        <dl className="overview-metrics">
          {metrics.map(({ label, count, icon, tone, meta }) => (
            <div
              className={`overview-metric-card overview-metric-${tone}`}
              data-nonzero={count > 0 ? "true" : undefined}
              key={label}
            >
              <dt className="overview-metric-term">
                <span className={`overview-metric-icon overview-metric-icon-${tone}`} aria-hidden="true">
                  <Icon icon={icon} size="xsm" color="inherit" />
                </span>
                <Text type="label" color="secondary" className="overview-metric-label">
                  {label}
                </Text>
              </dt>
              <dd className="overview-metric-value">
                <Text type="display-3" weight="semibold" hasTabularNumbers className="overview-metric-count">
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
        </dl>
      </VStack>

      <VStack as="section" gap={2} aria-labelledby="recent-checks-heading">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
          <Heading level={2} id="recent-checks-heading">
            Recent checks
          </Heading>
          <HStack gap={3} vAlign="center" wrap="wrap">
            <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
              Showing {recentChecks.length} of {total}
            </Text>
            <Link href="/?view=evidence" hasUnderline>
              View all checks
            </Link>
          </HStack>
        </HStack>

        <div className="overview-ledger">
          <div className="overview-ledger-header" aria-hidden="true">
            <span>Check &amp; source</span>
            <span>Checked (UTC)</span>
            <span className="overview-ledger-header-end">Outcome</span>
          </div>
          <ul className="overview-ledger-list">
            {recentChecks.map((check) => (
              <li key={check.id} className="overview-ledger-row">
                <div className="overview-ledger-primary">
                  <Link
                    href={evidenceHref(check.id)}
                    label={`${check.title} ${check.repository}`}
                    hasUnderline
                    className="overview-ledger-link"
                  >
                    {check.title}
                  </Link>
                  {check.provider === "google_workspace" ? (
                    <Text type="supporting" color="secondary" className="overview-ledger-repo">
                      <bdi>{check.repository}</bdi>
                    </Text>
                  ) : (
                    <Code size="inherit" color="secondary" className="overview-ledger-repo">
                      <bdi>{check.repository}</bdi>
                    </Code>
                  )}
                </div>
                <div className="overview-ledger-time">
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    <CheckTimestamp value={check.checkedAt} compact />
                  </Text>
                </div>
                <div className="overview-ledger-outcome">
                  <CheckResult status={check.status} />
                </div>
              </li>
            ))}
          </ul>
        </div>
      </VStack>
    </VStack>
  );
}
