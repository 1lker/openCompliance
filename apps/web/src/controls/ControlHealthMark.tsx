import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { DateText } from "../ui/DateText";
import { TightStack } from "../ui/layout";
import type { GroupTone } from "../ui/layout/GroupMark";
import { FRESHNESS_LABELS, FreshnessText } from "../ui/status/FreshnessText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";
import type { Control, ControlHealth, ControlFreshness } from "./transport";

export type ControlNextAction =
  | { kind: "review"; label: string }
  | { kind: "connect"; label: string; href: string }
  | { kind: "evidence"; label: string }
  | { kind: "edit"; label: string };

function providerInfo(provider: string | null) {
  if (!provider || !Object.hasOwn(providerDisplay, provider)) return undefined;
  return providerDisplay[provider as keyof typeof providerDisplay];
}

export function controlSourceName(provider: string | null): string {
  return providerInfo(provider)?.label ?? translate("source");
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
  compact = false,
}: {
  control: Control;
  size?: StatusTextSize;
  stacked?: boolean;
  /** The state alone, without its date or count, for register cells. */
  compact?: boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const health = control.health;
  if (!health) {
    if (!control.freshness) {
      return <Text type={size} color="secondary">{t("notAvailable")}</Text>;
    }
    if (compact) return <FreshnessStateMark state={control.freshness.state} size={size} />;
    if (stacked && control.freshness.date) {
      return (
        <StackedStatus
          mark={<FreshnessStateMark state={control.freshness.state} size={size} />}
          detail={<DateText value={control.freshness.date} />}
        />
      );
    }
    return <FreshnessText state={control.freshness.state} date={control.freshness.date} size={size} />;
  }
  return <HealthStateMark health={health} size={size} stacked={stacked} compact={compact} />;
}

/** A freshness state without its date: a register cell, or the line above a stacked date. */
function FreshnessStateMark({ state, size }: { state: ControlFreshness["state"]; size?: StatusTextSize }) {
  const label = FRESHNESS_LABELS[state];
  if (state === "current") return <StatusMark form="done" label={label} size={size} />;
  if (state === "stale") return <StatusMark form="attention" label={label} size={size} />;
  return <StatusMark form="plain" icon={state === "due_soon" ? "clock" : "oc:evidenceNeverProvided"} label={label} size={size} />;
}

/** Every pinned check the server counted for the control, whatever its result. */
export function totalChecks(health: ControlHealth): number {
  return health.failedChecks + health.insufficientChecks + health.notReportedChecks + health.passedChecks;
}

/** What a control's evidence state rests on, for the one mark its row carries. */
export function controlTone(control: Control): GroupTone {
  if (control.retirement || control.applicability === "excluded") return "idle";
  const state = control.health?.state ?? control.freshness?.state;
  switch (state) {
    case "check_failed": return "danger";
    case "check_insufficient": return "gap";
    case "required_items_missing":
    case "stale":
    case "source_disconnected":
    case "needs_work": return "attention";
    case "current":
    case "due_soon": return control.health ? "good" : "idle";
    default: return "idle";
  }
}

/** The name of a control's evidence state, for the mark's text alternative and its tip. */
export function controlStateLabel(control: Control): string {
  if (control.retirement) return translate("retired");
  if (control.applicability === "excluded") return translate("excluded");
  const health = control.health;
  switch (health?.state ?? control.freshness?.state) {
    case "check_failed": return translate("checkFailed");
    case "check_insufficient": return health && health.insufficientChecks > 0 ? translate("checkInsufficient") : translate("checkNotReported");
    case "required_items_missing": return translate("requiredEvidenceMissing");
    case "stale": return translate("stale");
    case "source_disconnected": return translate("needsAttention");
    case "needs_work": return translate("needsWork");
    case "due_soon": return translate("dueSoon");
    case "current": return translate("current");
    case "never_provided": return translate("noEvidence");
    case "retired": return translate("retired");
    case "excluded": return translate("excluded");
    default: return translate("notAvailable");
  }
}

/**
 * Why a control's evidence stands where it does, in words and with its figures (`2 of 18 checks failed`), for a list
 * whose rows carry the state itself as a mark. A state without a figure says its own name, so no row is left blank.
 */
export function ControlReason({ control }: { control: Control }) {
  const { t } = useTranslation("controls-frameworks");
  const health = control.health;
  if (!health || control.retirement || control.applicability === "excluded") return <>{controlStateLabel(control)}</>;
  const total = totalChecks(health);
  const evidence = health.evidenceDate ? <> <DateText value={health.evidenceDate} /></> : null;
  switch (health.state) {
    case "check_failed":
      return <>{total > 0 ? t("failedChecks", { value: formatCount(health.failedChecks), second: formatCount(total) }) : t("checkFailed")}</>;
    case "check_insufficient": {
      if (total === 0) return <>{controlStateLabel(control)}</>;
      return <>{health.insufficientChecks > 0
        ? t("insufficientOfTotal", { value: formatCount(health.insufficientChecks), total: formatCount(total) })
        : t("checksWithStatus", { value: formatCount(health.notReportedChecks), second: formatCount(total), third: t("notReported") })}</>;
    }
    case "required_items_missing":
      return <>{health.totalRequiredItems > 0
        ? t("requiredMissing", { value: formatCount(health.missingRequiredItems), total: formatCount(health.totalRequiredItems) })
        : t("requiredEvidenceMissing")}</>;
    case "needs_work":
      return <>{health.openRemediationCount > 1 ? t("recordOpenItems", { value: formatCount(health.openRemediationCount) }) : t("needsWork")}</>;
    case "source_disconnected": {
      const name = controlSourceName(health.sourceProvider);
      return <>{health.sourceExplicitlyDisconnected ? t("recordDisconnected", { value: name }) : t("recordNotConnected", { value: name })}</>;
    }
    case "stale": return <>{t("stale")}{evidence}</>;
    case "due_soon": return <>{t("dueSoon")}{evidence}</>;
    case "current":
      return total > 0 && health.passedChecks === total
        ? <>{t("passedChecks", { count: total, formattedCount: formatCount(total) })}</>
        : <>{t("current")}{evidence}</>;
    default: return <>{controlStateLabel(control)}</>;
  }
}

export function HealthStateMark({
  health,
  size,
  stacked = false,
  compact = false,
}: {
  health: ControlHealth;
  size?: StatusTextSize;
  stacked?: boolean;
  compact?: boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const renderMark = (
    mark: (detail?: ReactNode) => ReactNode,
    detail?: ReactNode,
  ) => (compact
    ? <>{mark(undefined)}</>
    : stacked ? <StackedStatus mark={mark(undefined)} detail={detail} /> : <>{mark(detail)}</>);

  switch (health.state) {
    case "retired":
      return <StatusMark form="plain" label={t("retired")} size={size} />;
    case "excluded":
      return <StatusMark form="plain" label={t("excluded")} size={size} />;
    case "check_failed": {
      const failedAt = health.latestFailedCheckAt
        ?? (health.latestCheckResult === "failed" ? health.latestCheckAt : null);
      const total = totalChecks(health);
      const detail = total > 1
        ? t("failedChecks", { value: health.failedChecks, second: formatCount(total) })
        : failedAt
          ? <DateText value={failedAt} />
          : undefined;
      return renderMark((d) => <StatusMark form="failure" label={t("checkFailed")} detail={d} size={size} />, detail);
    }
    case "check_insufficient": {
      const insufficient = health.insufficientChecks > 0;
      const label = insufficient ? t("checkInsufficient") : t("checkNotReported");
      const count = insufficient ? health.insufficientChecks : health.notReportedChecks;
      const total = totalChecks(health);
      const insufficientAt = health.latestCheckResult === "insufficient_evidence"
        || (health.latestCheckResult === "passed" && health.notReportedChecks > 0)
        ? health.latestCheckAt
        : null;
      const detail = total > 1
        ? t("checksWithStatus", { value: count, second: formatCount(total), third: insufficient ? t("insufficientResult") : t("notReported") })
        : insufficientAt
          ? <DateText value={insufficientAt} />
          : undefined;
      return renderMark((d) => <StatusMark form="attention" label={label} detail={d} size={size} />, detail);
    }
    case "needs_work": {
      const detail = health.openRemediationDueOn
        ? <>{t("dueText")} <DateText value={health.openRemediationDueOn} /></>
        : health.openRemediationCount > 1
          ? t("recordOpenItems", { value: formatCount(health.openRemediationCount) })
          : t("openRemediation");
      return renderMark((d) => <StatusMark form="attention" label={t("needsWork")} detail={d} size={size} />, detail);
    }
    case "source_disconnected": {
      const name = controlSourceName(health.sourceProvider);
      const label = health.sourceExplicitlyDisconnected ? t("recordDisconnected", { value: name }) : t("recordNotConnected", { value: name });
      const detail = health.evidenceDate ? <DateText value={health.evidenceDate} /> : undefined;
      return renderMark((d) => <StatusMark form="attention" label={label} detail={d} size={size} />, detail);
    }
    case "required_items_missing": {
      const evidenced = Math.max(0, health.totalRequiredItems - health.missingRequiredItems);
      const detail = health.totalRequiredItems > 0
        ? t("requiredItemsPresent", { value: evidenced, second: health.totalRequiredItems })
        : undefined;
      return renderMark((d) => <StatusMark form="attention" label={t("requiredEvidenceMissing")} detail={d} size={size} />, detail);
    }
    case "stale":
      return renderMark(
        (d) => <StatusMark form="attention" label={t("stale")} detail={d} size={size} />,
        health.evidenceDate ? <DateText value={health.evidenceDate} /> : undefined,
      );
    case "due_soon":
      return renderMark(
        (d) => <StatusMark form="plain" icon="clock" label={t("dueSoon")} detail={d} size={size} />,
        health.evidenceDate ? <>{t("dueText")} <DateText value={health.evidenceDate} /></> : undefined,
      );
    case "never_provided":
      return <StatusMark form="plain" label={t("noEvidence")} size={size} />;
    case "current":
      return renderMark(
        (d) => <StatusMark form="done" label={t("current")} detail={d} size={size} />,
        health.evidenceDate ? <DateText value={health.evidenceDate} /> : undefined,
      );
  }
}

/** Where the connector behind the control's automated test is set up, for a member who may open that. */
export function controlSourceSetup(access: WorkspaceAccess, provider: string | null): string | undefined {
  return canOpenProviderSetup(access, provider) ? (providerInfo(provider)?.setup.href ?? undefined) : undefined;
}

/**
 * Picks the adaptive primary action for an active control from its review urgency and server
 * health: overdue/due-soon reviews come first, then permitted source setup or failing/missing
 * evidence, otherwise editing.
 */
export function controlNextAction(control: Control, access?: WorkspaceAccess): ControlNextAction | null {
  if (control.retirement) return null;
  // An excluded control asks for no review and no evidence.
  if (control.applicability === "excluded") return { kind: "edit", label: translate("editControl") };
  if (control.reviewState === "overdue" || control.reviewState === "due_soon") {
    return { kind: "review", label: translate("recordReview") };
  }
  const state = control.health?.state;
  if (state === "source_disconnected") {
    const provider = control.health?.sourceProvider ?? null;
    const info = providerInfo(provider);
    const canOpen = access ? canOpenProviderSetup(access, provider) : Boolean(info?.setup.href);
    if (canOpen && info?.setup.href) {
      return { kind: "connect", label: translate("connect1", { value: info.label }), href: info.setup.href };
    }
  }
  if (
    state === "check_failed"
    || state === "check_insufficient"
    || state === "required_items_missing"
    || state === "stale"
    || state === "never_provided"
  ) {
    return { kind: "evidence", label: translate("addEvidence") };
  }
  return { kind: "edit", label: translate("editControl") };
}
