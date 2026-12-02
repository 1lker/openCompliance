import { Badge } from "@astryxdesign/core/Badge";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconColor, type IconName } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Check, CheckStatus } from "./api";
import "./workspace-overview.css";

const results = {
  passed: { label: "Passed", icon: "check", variant: "neutral" },
  failed: { label: "Failed", icon: "close", variant: "error" },
  insufficient_evidence: { label: "Insufficient evidence", icon: "warning", variant: "warning" },
} as const;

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
  const { label, icon, variant } = results[status];
  return (
    <Badge
      className="result-badge"
      variant={variant}
      icon={<Icon icon={icon} />}
      label={<span className="result-label">{label}</span>}
    />
  );
}

type MetricSpec = {
  label: string;
  count: number;
  outcome: "total" | CheckStatus;
  icon: IconName;
  iconColor: IconColor;
};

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
  const metrics: MetricSpec[] = [
    {
      label: "Total checks",
      count: checks.length,
      outcome: "total",
      icon: "viewColumns",
      iconColor: "secondary",
    },
    {
      label: "Failed",
      count: counts.failed,
      outcome: "failed",
      icon: "close",
      iconColor: "error",
    },
    {
      label: "Insufficient evidence",
      count: counts.insufficient_evidence,
      outcome: "insufficient_evidence",
      icon: "warning",
      iconColor: "warning",
    },
    {
      label: "Passed",
      count: counts.passed,
      outcome: "passed",
      icon: "check",
      iconColor: "secondary",
    },
  ];
  const recent = checks.slice(0, 5);
  const latestCheckedAt = latestTimestamp(checks);
  const repositoryCount = repositories.size;

  return (
    <VStack gap={6} className="workspace-overview">
      <VStack as="section" gap={3} aria-labelledby="check-results-heading">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
          <Heading level={2} id="check-results-heading">Check results</Heading>
          {latestCheckedAt && (
            <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
              Latest check <CheckTimestamp value={latestCheckedAt} />
            </Text>
          )}
        </HStack>

        <dl className="overview-metrics">
          {metrics.map(({ label, count, outcome, icon, iconColor }) => (
            <div
              className="overview-metric-card"
              data-outcome={outcome}
              data-nonzero={count > 0 ? "true" : undefined}
              key={label}
            >
              <dt className="overview-metric-term">
                <Icon icon={icon} size="xsm" color={iconColor} />
                <Text type="label" color="secondary">{label}</Text>
              </dt>
              <dd className="overview-metric-value">
                <Text type="display-3" weight="semibold" hasTabularNumbers className="overview-metric-count">
                  {count}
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
          <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
            Observed posture across {repositoryCount} {repositoryCount === 1 ? "repository" : "repositories"}:{" "}
            {counts.passed} passed, {counts.failed} failed, {counts.insufficient_evidence} with insufficient evidence.
          </Text>
        </div>
      </VStack>

      <VStack as="section" gap={3} aria-labelledby="recent-checks-heading">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
          <Heading level={2} id="recent-checks-heading">Recent checks</Heading>
          <HStack gap={3} vAlign="center" wrap="wrap">
            <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
              Showing {recent.length} of {checks.length}
            </Text>
            {checks.length > recent.length && (
              <Link href="/?view=evidence" hasUnderline>View all checks</Link>
            )}
          </HStack>
        </HStack>

        <div className="overview-ledger">
          <div className="overview-ledger-header" aria-hidden="true">
            <Text as="span" type="supporting" color="secondary" weight="medium">Check &amp; repository</Text>
            <Text as="span" type="supporting" color="secondary" weight="medium">Outcome</Text>
          </div>
          <List density="balanced" hasDividers edge="flush" className="overview-ledger-list">
            {recent.map((check) => (
              <ListItem
                key={check.id}
                className="overview-ledger-row"
                label={
                  <HStack as="span" gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-ledger-row-top">
                    <Link
                      href={evidenceHref(check.id)}
                      label={`${check.title} ${check.repository}`}
                      hasUnderline
                      className="overview-ledger-link"
                    >
                      {check.title}
                    </Link>
                    <CheckResult status={check.status} />
                  </HStack>
                }
                description={
                  <HStack as="span" gap={2} vAlign="center" wrap="wrap" className="overview-ledger-meta">
                    <Code size="inherit" color="secondary" className="overview-ledger-repo">
                      <bdi>{check.repository}</bdi>
                    </Code>
                    <Text type="supporting" color="secondary" hasTabularNumbers>
                      <CheckTimestamp value={check.checkedAt} />
                    </Text>
                  </HStack>
                }
              />
            ))}
          </List>
        </div>

        {checks.length <= recent.length && (
          <div>
            <Link href="/?view=evidence" hasUnderline>View all checks</Link>
          </div>
        )}
      </VStack>
    </VStack>
  );
}
