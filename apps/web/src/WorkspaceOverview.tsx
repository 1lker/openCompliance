import { Badge } from "@astryxdesign/core/Badge";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Check, CheckStatus } from "./api";
import "./workspace-overview.css";

const results: Record<
  CheckStatus,
  { label: string; icon: IconName; variant: "neutral" | "error" | "warning"; tone: "passed" | "failed" | "insufficient" }
> = {
  passed: { label: "Passed", icon: "check", variant: "neutral", tone: "passed" },
  failed: { label: "Failed", icon: "close", variant: "error", tone: "failed" },
  insufficient_evidence: {
    label: "Insufficient evidence",
    icon: "warning",
    variant: "warning",
    tone: "insufficient",
  },
};

const dateFormatter = new Intl.DateTimeFormat("en-GB", {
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

export function evidenceHref(checkId: string) {
  return `/?${new URLSearchParams({ view: "evidence", check: checkId })}`;
}

export function CheckTimestamp({ value }: { value: string }) {
  const date = new Date(value);
  const fraction = value.match(/\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1];
  const text = fraction
    ? dateFormatter.formatToParts(date).map((part) =>
        part.type === "second" ? `${part.value}.${fraction}` : part.value,
      ).join("")
    : dateFormatter.format(date);

  return <time dateTime={value} className="check-timestamp">{text}</time>;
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

function shareLabel(count: number, total: number) {
  if (total === 0) return "0% of checks";
  return `${Math.round((count / total) * 100)}% of checks`;
}

function latestTimestamp(checks: Check[]): string | undefined {
  let latest: Check | undefined;
  let latestMs = -Infinity;
  for (const check of checks) {
    const ms = Date.parse(check.checkedAt);
    if (Number.isFinite(ms) && ms > latestMs) {
      latest = check;
      latestMs = ms;
    }
  }
  return latest?.checkedAt ?? checks[0]?.checkedAt;
}

export default function WorkspaceOverview({ checks }: { checks: Check[] }) {
  const counts = { passed: 0, failed: 0, insufficient_evidence: 0 };
  const repositories = new Set<string>();
  for (const check of checks) {
    counts[check.status] += 1;
    repositories.add(check.repository);
  }

  const total = checks.length;
  const repositoryCount = repositories.size;
  const latestCheckedAt = latestTimestamp(checks);
  const metrics: MetricSpec[] = [
    {
      label: "Total checks",
      count: total,
      icon: "viewColumns",
      tone: "total",
      meta: `${repositoryCount} ${repositoryCount === 1 ? "repository" : "repositories"} observed`,
    },
    {
      label: "Failed",
      count: counts.failed,
      icon: "close",
      tone: "failed",
      meta: shareLabel(counts.failed, total),
    },
    {
      label: "Insufficient evidence",
      count: counts.insufficient_evidence,
      icon: "warning",
      tone: "insufficient",
      meta: shareLabel(counts.insufficient_evidence, total),
    },
    {
      label: "Passed",
      count: counts.passed,
      icon: "check",
      tone: "passed",
      meta: shareLabel(counts.passed, total),
    },
  ];
  const recent = checks.slice(0, 5);

  return (
    <VStack gap={6} className="workspace-overview">
      <VStack as="section" gap={3} aria-labelledby="check-results-heading">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
          <Heading level={2} id="check-results-heading">Check results</Heading>
          {latestCheckedAt && (
            <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
              Latest observation · <CheckTimestamp value={latestCheckedAt} />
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
                <Text type="label" color="secondary" className="overview-metric-label">{label}</Text>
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

        <div className="overview-posture-summary">
          <div className="overview-posture-bar" aria-hidden="true">
            {counts.failed > 0 && (
              <span
                className="overview-posture-segment overview-posture-failed"
                style={{ flexGrow: counts.failed }}
              />
            )}
            {counts.insufficient_evidence > 0 && (
              <span
                className="overview-posture-segment overview-posture-insufficient"
                style={{ flexGrow: counts.insufficient_evidence }}
              />
            )}
            {counts.passed > 0 && (
              <span
                className="overview-posture-segment overview-posture-passed"
                style={{ flexGrow: counts.passed }}
              />
            )}
          </div>
          <HStack gap={4} justify="between" vAlign="center" wrap="wrap" className="overview-posture-caption">
            <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
              Observed posture across {repositoryCount} {repositoryCount === 1 ? "repository" : "repositories"}
            </Text>
            <HStack gap={3} wrap="wrap" vAlign="center">
              <span className="overview-legend-item">
                <span className="overview-legend-dot overview-legend-dot-failed" aria-hidden="true" />
                <Text type="supporting" color="secondary" hasTabularNumbers>{counts.failed} failed</Text>
              </span>
              <span className="overview-legend-item">
                <span className="overview-legend-dot overview-legend-dot-insufficient" aria-hidden="true" />
                <Text type="supporting" color="secondary" hasTabularNumbers>{counts.insufficient_evidence} insufficient</Text>
              </span>
              <span className="overview-legend-item">
                <span className="overview-legend-dot overview-legend-dot-passed" aria-hidden="true" />
                <Text type="supporting" color="secondary" hasTabularNumbers>{counts.passed} passed</Text>
              </span>
            </HStack>
          </HStack>
        </div>
      </VStack>

      <VStack as="section" gap={3} aria-labelledby="recent-checks-heading">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
          <Heading level={2} id="recent-checks-heading">Recent checks</Heading>
          <HStack gap={3} vAlign="center" wrap="wrap">
            <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
              Showing {recent.length} of {total}
            </Text>
            <Link href="/?view=evidence" hasUnderline>View all checks</Link>
          </HStack>
        </HStack>

        <div className="overview-ledger">
          <div className="overview-ledger-header" aria-hidden="true">
            <span>Check &amp; repository</span>
            <span>Checked (UTC)</span>
            <span className="overview-ledger-header-end">Outcome</span>
          </div>
          <ul className="overview-ledger-list">
            {recent.map((check) => (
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
                  <Code size="inherit" color="secondary" className="overview-ledger-repo">
                    <bdi>{check.repository}</bdi>
                  </Code>
                </div>
                <div className="overview-ledger-time">
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    <CheckTimestamp value={check.checkedAt} />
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
