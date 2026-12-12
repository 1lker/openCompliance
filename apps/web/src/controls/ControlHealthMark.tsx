import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { DateText } from "../ui/DateText";
import { InlineRow, TightStack } from "../ui/layout";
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

export function disconnectedSourceNotice(
  health: ControlHealth | null | undefined,
  access?: WorkspaceAccess,
): DisconnectedSourceNotice | null {
  if (!health?.sourceDisconnected) return null;
  const info = providerInfo(health.sourceProvider);
  const name = info?.label ?? "Source";
  const title = health.sourceExplicitlyDisconnected
    ? `${name} is disconnected.`
    : `${name} is not connected.`;
  const description = health.latestCheckResult
    ? "Past checks stay readable; new checks need a connection."
    : "Connect this source to run automated checks.";
  const setup = info?.setup;
  const canOpen = access ? canOpenProviderSetup(access, health.sourceProvider) : Boolean(setup?.href);
  return {
    title,
    description,
    actionLabel: canOpen && setup?.href ? setup.label : undefined,
    actionHref: canOpen && setup?.href ? setup.href : undefined,
  };
}

function StackedStatus({
  mark,
  detail,
}: {
  mark: ReactNode;
  detail?: ReactNode;
}) {
  if (!detail) return <>{mark}</>;
  return (
    <TightStack>
      {mark}
      <Text type="supporting" color="secondary">{detail}</Text>
    </TightStack>
  );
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
  stacked = false,
}: {
  control: Control;
  size?: StatusTextSize;
  stacked?: boolean;
}) {
  const health = control.health;
  if (!health) {
    if (!control.freshness) {
      return <Text type={size} color="secondary">Not available</Text>;
    }
    if (stacked && control.freshness.date) {
      return (
        <StackedStatus
          mark={<FreshnessText state={control.freshness.state} date={null} size={size} />}
          detail={<DateText value={control.freshness.date} />}
        />
      );
    }
    return <FreshnessText state={control.freshness.state} date={control.freshness.date} size={size} />;
  }
  return <HealthStateMark health={health} size={size} stacked={stacked} />;
}

export function HealthStateMark({
  health,
  size,
  stacked = false,
}: {
  health: ControlHealth;
  size?: StatusTextSize;
  stacked?: boolean;
}) {
  const renderMark = (
    mark: (detail?: ReactNode) => ReactNode,
    detail?: ReactNode,
  ) => (stacked ? <StackedStatus mark={mark(undefined)} detail={detail} /> : <>{mark(detail)}</>);

  switch (health.state) {
    case "retired":
      return <StatusMark form="plain" label="Retired" size={size} />;
    case "excluded":
      return <StatusMark form="plain" label="Excluded" size={size} />;
    case "check_failed": {
      const failedAt = health.latestFailedCheckAt
        ?? (health.latestCheckResult === "failed" ? health.latestCheckAt : null);
      const detail = health.failedChecks > 1
        ? `${health.failedChecks} checks`
        : failedAt
          ? <DateText value={failedAt} />
          : undefined;
      return renderMark((d) => <StatusMark form="failure" label="Check failed" detail={d} size={size} />, detail);
    }
    case "check_insufficient": {
      const label = health.insufficientChecks > 0 ? "Check insufficient" : "Check not reported";
      const count = health.insufficientChecks > 0 ? health.insufficientChecks : health.notReportedChecks;
      const insufficientAt = health.latestCheckResult === "insufficient_evidence"
        || (health.latestCheckResult === "passed" && health.notReportedChecks > 0)
        ? health.latestCheckAt
        : null;
      const detail = count > 1
        ? `${count} checks`
        : insufficientAt
          ? <DateText value={insufficientAt} />
          : undefined;
      return renderMark((d) => <StatusMark form="attention" label={label} detail={d} size={size} />, detail);
    }
    case "needs_work": {
      const detail = health.openRemediationDueOn
        ? <>due <DateText value={health.openRemediationDueOn} /></>
        : health.openRemediationCount > 1
          ? `${health.openRemediationCount} open items`
          : "open remediation";
      return renderMark((d) => <StatusMark form="attention" label="Needs work" detail={d} size={size} />, detail);
    }
    case "source_disconnected": {
      const name = sourceLabel(health.sourceProvider);
      const label = health.sourceExplicitlyDisconnected ? `${name} disconnected` : `${name} not connected`;
      const detail = health.evidenceDate ? <DateText value={health.evidenceDate} /> : undefined;
      return renderMark((d) => <StatusMark form="attention" label={label} detail={d} size={size} />, detail);
    }
    case "required_items_missing": {
      const evidenced = Math.max(0, health.totalRequiredItems - health.missingRequiredItems);
      const detail = health.totalRequiredItems > 0
        ? `${evidenced} of ${health.totalRequiredItems} required`
        : undefined;
      return renderMark((d) => <StatusMark form="attention" label="Required evidence missing" detail={d} size={size} />, detail);
    }
    case "stale":
      return renderMark(
        (d) => <StatusMark form="attention" label="Stale" detail={d} size={size} />,
        health.evidenceDate ? <DateText value={health.evidenceDate} /> : undefined,
      );
    case "due_soon":
      return renderMark(
        (d) => <StatusMark form="plain" icon="clock" label="Due soon" detail={d} size={size} />,
        health.evidenceDate ? <>due <DateText value={health.evidenceDate} /></> : undefined,
      );
    case "never_provided":
      return <StatusMark form="plain" label="No evidence" size={size} />;
    case "current":
      return renderMark(
        (d) => <StatusMark form="done" label="Current" detail={d} size={size} />,
        health.evidenceDate ? <DateText value={health.evidenceDate} /> : undefined,
      );
  }
}

/** Shows the newest pinned check result for a control, when any check is linked. */
export function ControlLatestCheck({
  control,
  size,
  stacked = false,
}: {
  control: Control;
  size?: StatusTextSize;
  stacked?: boolean;
}) {
  const result = control.health?.latestCheckResult;
  if (!result) {
    return <Text type={size} color="secondary">No checks</Text>;
  }
  const at = control.health?.latestCheckAt;
  if (stacked) {
    return (
      <TightStack>
        <CheckResultBadge result={result} size={size} />
        {at && (
          <Text type="supporting" color="secondary">
            <DateText value={at} />
          </Text>
        )}
      </TightStack>
    );
  }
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
 * health: overdue/due-soon reviews come first, then permitted source setup or failing/missing
 * evidence, otherwise editing.
 */
export function controlNextAction(control: Control, access?: WorkspaceAccess): ControlNextAction | null {
  if (control.retirement) return null;
  if (control.reviewState === "overdue" || control.reviewState === "due_soon") {
    return { kind: "review", label: "Record review" };
  }
  const state = control.health?.state;
  if (state === "source_disconnected") {
    const provider = control.health?.sourceProvider ?? null;
    const info = providerInfo(provider);
    const canOpen = access ? canOpenProviderSetup(access, provider) : Boolean(info?.setup.href);
    if (canOpen && info?.setup.href) {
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
