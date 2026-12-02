import { Badge } from "@astryxdesign/core/Badge";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Check, CheckStatus } from "./api";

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

  return <time dateTime={value}>{text}</time>;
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

export default function WorkspaceOverview({ checks }: { checks: Check[] }) {
  const counts = { passed: 0, failed: 0, insufficient_evidence: 0 };
  for (const check of checks) counts[check.status] += 1;
  const metrics = [
    { label: "Total checks", count: checks.length },
    { label: "Failed", count: counts.failed },
    { label: "Insufficient evidence", count: counts.insufficient_evidence },
    { label: "Passed", count: counts.passed },
  ];
  const recent = checks.slice(0, 5);

  return (
    <VStack gap={6} className="workspace-overview">
      <VStack as="section" gap={3} aria-labelledby="check-results-heading">
        <Heading level={2} id="check-results-heading">Check results</Heading>
        <dl className="overview-metrics">
          {metrics.map(({ label, count }) => (
            <VStack as="div" gap={1} key={label}>
              <dt><Text type="label" color="secondary">{label}</Text></dt>
              <dd><Text type="display-3" hasTabularNumbers>{count}</Text></dd>
            </VStack>
          ))}
        </dl>
      </VStack>

      <Divider />

      <VStack as="section" gap={2} aria-labelledby="recent-checks-heading">
        <Heading level={2} id="recent-checks-heading">Recent checks</Heading>
        <List density="balanced" hasDividers edge="flush">
          {recent.map((check) => (
            <ListItem
              key={check.id}
              label={
                <HStack as="span" gap={2} justify="between" vAlign="center" wrap="wrap">
                  <Link href={evidenceHref(check.id)} label={`${check.title} ${check.repository}`} hasUnderline>
                    {check.title}
                  </Link>
                  <CheckResult status={check.status} />
                </HStack>
              }
              description={
                <HStack as="span" gap={2} vAlign="center" wrap="wrap">
                  <Text type="supporting" color="secondary">{check.repository}</Text>
                  <Text type="supporting" color="secondary"><CheckTimestamp value={check.checkedAt} /></Text>
                </HStack>
              }
            />
          ))}
        </List>
        {checks.length > recent.length && (
          <Link href="/?view=evidence" hasUnderline>View all checks</Link>
        )}
      </VStack>
    </VStack>
  );
}
