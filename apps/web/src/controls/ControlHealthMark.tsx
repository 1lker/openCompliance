import { Text } from "@astryxdesign/core/Text";
import { providerDisplay } from "../connectors/providerDisplay";
import { DateText } from "../ui/DateText";
import { InlineRow } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { FreshnessText } from "../ui/status/FreshnessText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";
import type { Control, ControlHealth } from "./transport";

export type ControlNextAction =
  | { kind: "review"; label: "Record review" }
  | { kind: "connect"; label: string; href: string }
  | { kind: "evidence"; label: "Add evidence" }
  | { kind: "edit"; label: "Edit control" };

export type DisconnectedSourceNotice = {
  title: string;
  description: string;
  actionLabel?: string;
  actionHref?: string;
};

function providerInfo(provider: string | null) {
  if (!provider || !Object.hasOwn(providerDisplay, provider)) return undefined;
  return providerDisplay[provider as keyof typeof providerDisplay];
}

function sourceLabel(provider: string | null): string {
  return providerInfo(provider)?.label ?? "Source";
}

export function disconnectedSourceNotice(health: ControlHealth | null | undefined): DisconnectedSourceNotice | null {
  if (!health?.sourceDisconnected) return null;
  const info = providerInfo(health.sourceProvider);
  const name = info?.label ?? "Source";
  const title = health.sourceExplicitlyDisconnected
    ? `${name} is disconnected.`
    : `${name} is not connected.`;
  const description = health.latestCheckResult
    ? "Historical checks remain on this control; new checks cannot run until it is connected."
    : "Automated checks cannot run until this source is connected.";
  const setup = info?.setup;
  return {
    title,
    description,
    actionLabel: setup?.href ? setup.label : undefined,
    actionHref: setup?.href ?? undefined,
  };
}

/**
 * Shared control health mark composed from `StatusMark` so the register, peek, and record header
 * always show the exact same server-computed health (never claiming "Current" when a linked check
 * failed or lacked evidence, a required item is missing/stale, the automated source connector is
 * disconnected, or a "Needs work" review has open remediation).
 */
export function ControlHealthMark({
  control,
  size,
}: {
  control: Control;
  size?: StatusTextSize;
}) {
  const health = control.health;
  if (!health) {
    if (!control.freshness) {
      return <Text type={size} color="secondary">Not available</Text>;
    }
    return <FreshnessText state={control.freshness.state} date={control.freshness.date} size={size} />;
  }
  return <HealthStateMark health={health} size={size} />;
}

export function HealthStateMark({
  health,
  size,
}: {
  health: ControlHealth;
  size?: StatusTextSize;
}) {
  switch (health.state) {
    case "retired":
      return <StatusMark form="plain" label="Retired" size={size} />;
    case "excluded":
      return <StatusMark form="plain" label="Excluded" size={size} />;
    case "check_failed": {
      const detail = health.failedChecks > 1
        ? `${health.failedChecks} checks`
        : health.latestCheckAt
          ? <DateText value={health.latestCheckAt} />
          : undefined;
      return <StatusMark form="failure" label="Check failed" detail={detail} size={size} />;
    }
    case "check_insufficient": {
      const label = health.insufficientChecks > 0 ? "Check insufficient" : "Check not reported";
      const count = health.insufficientChecks > 0 ? health.insufficientChecks : health.notReportedChecks;
      const detail = count > 1
        ? `${count} checks`
        : health.latestCheckAt
          ? <DateText value={health.latestCheckAt} />
          : undefined;
      return <StatusMark form="attention" label={label} detail={detail} size={size} />;
    }
    case "needs_work": {
      const detail = health.openRemediationDueOn
        ? <>due <DateText value={health.openRemediationDueOn} /></>
        : health.openRemediationCount > 1
          ? `${health.openRemediationCount} open items`
          : "open remediation";
      return <StatusMark form="attention" label="Needs work" detail={detail} size={size} />;
    }
    case "source_disconnected": {
      const name = sourceLabel(health.sourceProvider);
      const label = health.sourceExplicitlyDisconnected ? `${name} disconnected` : `${name} not connected`;
      const detail = health.evidenceDate ? <DateText value={health.evidenceDate} /> : undefined;
      return <StatusMark form="attention" label={label} detail={detail} size={size} />;
    }
    case "required_items_missing": {
      const evidenced = Math.max(0, health.totalRequiredItems - health.missingRequiredItems);
      const detail = health.totalRequiredItems > 0
        ? `${evidenced} of ${health.totalRequiredItems} required`
        : undefined;
      return <StatusMark form="attention" label="Required evidence missing" detail={detail} size={size} />;
    }
    case "stale":
      return (
        <StatusMark
          form="attention"
          label="Stale"
          detail={health.evidenceDate ? <DateText value={health.evidenceDate} /> : undefined}
          size={size}
        />
      );
    case "due_soon":
      return (
        <StatusMark
          form="plain"
          icon="clock"
          label="Due soon"
          detail={health.evidenceDate ? <>due <DateText value={health.evidenceDate} /></> : undefined}
          size={size}
        />
      );
    case "never_provided":
      return <StatusMark form="plain" label="No evidence" size={size} />;
    case "current":
      return (
        <StatusMark
          form="done"
          label="Current"
          detail={health.evidenceDate ? <DateText value={health.evidenceDate} /> : undefined}
          size={size}
        />
      );
  }
}

/** Shows the newest pinned check result for a control, when any check is linked. */
export function ControlLatestCheck({ control, size }: { control: Control; size?: StatusTextSize }) {
  const result = control.health?.latestCheckResult;
  if (!result) {
    return <Text type={size} color="secondary">No checks</Text>;
  }
  const at = control.health?.latestCheckAt;
  return (
    <InlineRow>
      <CheckResultBadge result={result} size={size} />
      {at && (
        <Text type={size ?? "supporting"} color="secondary">
          <DateText value={at} />
        </Text>
      )}
    </InlineRow>
  );
}

/**
 * Picks the adaptive primary action for an active control from its review urgency and server
 * health: overdue/due-soon reviews come first, then failing/missing evidence, otherwise editing.
 */
export function controlNextAction(control: Control): ControlNextAction | null {
  if (control.retirement) return null;
  if (control.reviewState === "overdue" || control.reviewState === "due_soon") {
    return { kind: "review", label: "Record review" };
  }
  const state = control.health?.state;
  if (state === "source_disconnected") {
    const info = providerInfo(control.health?.sourceProvider ?? null);
    if (info?.setup.href) {
      return { kind: "connect", label: `Connect ${info.label}`, href: info.setup.href };
    }
  }
  if (
    state === "check_failed"
    || state === "check_insufficient"
    || state === "required_items_missing"
    || state === "stale"
    || state === "never_provided"
  ) {
    return { kind: "evidence", label: "Add evidence" };
  }
  return { kind: "edit", label: "Edit control" };
}
