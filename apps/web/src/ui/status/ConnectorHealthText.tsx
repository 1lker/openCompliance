import { Icon } from "@astryxdesign/core/Icon";
import { DetailTip } from "../DescriptionTip";
import { InlineRow } from "../layout/InlineFacts";
import { translate } from "../../i18n/controlsFrameworks";
import type { ReactNode } from "react";
import type { ConnectorHealth } from "../../api";
import { formOf, StatusMark, type BadgeTone, type StatusAppearance, type StatusTextSize } from "./StatusMark";

/** The connection states the kit draws: the API's health, plus a connection that is failing. */
export type ConnectionHealthState = ConnectorHealth | "failing";

type HealthForm =
  | { label: string; form: "done" | "plain" }
  | { label: string; form: "badge"; tone: BadgeTone };

const CONNECTED: HealthForm = { get label() { return translate("connected"); }, form: "done" };
const NEEDS_ATTENTION: HealthForm = { get label() { return translate("needsAttention"); }, form: "badge", tone: "warning" };

/**
 * Connection health is its own fact, never merged with coverage or a check result. A working
 * connection is done, the good outcome next to the badges; a connection nobody set up, or one whose settings are
 * saved and that never reached its source, is a plain word. A
 * degraded or revoked one is a warning badge, and a failing one (access refused, unreachable, a failed probe) an
 * error badge with its own words: a broken connection is the one row in a list of connectors the reader must notice,
 * and the same words never stand on one page in two colours.
 */
export const CONNECTOR_HEALTH_FORMS: Record<ConnectionHealthState, HealthForm> = {
  not_configured: { get label() { return translate("notConnected"); }, form: "plain" },
  // Its settings are saved and nothing has reached the source yet (a consent or a first read is still owed):
  // not a working connection, so never the done mark.
  configured: { get label() { return translate("notCheckedYet"); }, form: "plain" },
  verified: CONNECTED,
  degraded: NEEDS_ATTENTION,
  revoked: NEEDS_ATTENTION,
  failing: { get label() { return translate("notWorking"); }, form: "badge", tone: "error" },
};

export function MissingSettingsText({ size }: { size?: StatusTextSize }) {
  return <StatusMark form="badge" tone="warning" label={translate("settingsMissing")} size={size} />;
}

export function ConnectorHealthText({ state, reason, size, appearance, settingsMissing, compact }: {
  /** Use a compact status in a phone page title. Leave all explanations in full. */
  compact?: boolean;
  settingsMissing?: boolean;
  state: ConnectionHealthState;
  reason?: ReactNode;
  size?: StatusTextSize;
  appearance?: StatusAppearance;
}) {
  const health: HealthForm = formOf(CONNECTOR_HEALTH_FORMS, state);
  const mark = compact && state === "configured" && !reason ? (
    <span className="oc-connection-unchecked">
      <DetailTip label={health.label} description={health.label} icon={<Icon icon="oc:notRun" size="md" />} />
    </span>
  ) : health.form === "badge"
    ? <StatusMark form="badge" tone={health.tone} label={health.label} detail={reason} size={size} />
    : <StatusMark form={health.form} appearance={appearance} label={health.label} detail={reason} size={size} />;
  return settingsMissing ? <InlineRow as="span">{mark}<MissingSettingsText size={size} /></InlineRow> : mark;
}
