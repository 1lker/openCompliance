import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { StatusDot, type StatusDotVariant } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import type { ConnectorHealth } from "../../api";
import "../icons";
import "../ui.css";

type HealthForm = { label: string; variant: StatusDotVariant; icon: IconName | `oc:${string}` };

const CONNECTED: HealthForm = { label: "Connected", variant: "neutral", icon: "oc:connected" };
const NEEDS_ATTENTION: HealthForm = { label: "Needs attention", variant: "warning", icon: "oc:needsAttention" };

/**
 * Connection health is its own fact, never merged with coverage or a check result: a dot, an icon
 * and a label per state. Only a degraded or revoked connection asks for attention.
 */
export const CONNECTOR_HEALTH_FORMS: Record<ConnectorHealth, HealthForm> = {
  not_configured: { label: "Not connected", variant: "neutral", icon: "oc:notConnected" },
  configured: CONNECTED,
  verified: CONNECTED,
  degraded: NEEDS_ATTENTION,
  revoked: NEEDS_ATTENTION,
};

export function ConnectorHealthText({ state }: { state: ConnectorHealth }) {
  const form = CONNECTOR_HEALTH_FORMS[state];
  return (
    <HStack as="span" gap={1.5} vAlign="center" className="oc-status-text">
      <StatusDot variant={form.variant} label={form.label} icon={<Icon icon={form.icon} size="xsm" />} />
      <Text>{form.label}</Text>
    </HStack>
  );
}
