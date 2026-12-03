import type { ReactNode } from "react";
import type { ConnectorHealth } from "../../api";
import { StatusMark } from "./StatusMark";

type HealthForm = { label: string; form: "on" | "plain" | "attention" };

const CONNECTED: HealthForm = { label: "Connected", form: "on" };
const NEEDS_ATTENTION: HealthForm = { label: "Needs attention", form: "attention" };

/**
 * Connection health is its own fact, never merged with coverage or a check result. A working
 * connection is on, a degraded or revoked one asks for attention, and a connection nobody
 * set up is a plain word.
 */
export const CONNECTOR_HEALTH_FORMS: Record<ConnectorHealth, HealthForm> = {
  not_configured: { label: "Not connected", form: "plain" },
  configured: CONNECTED,
  verified: CONNECTED,
  degraded: NEEDS_ATTENTION,
  revoked: NEEDS_ATTENTION,
};

export function ConnectorHealthText({ state, reason }: { state: ConnectorHealth; reason?: ReactNode }) {
  const { label, form } = CONNECTOR_HEALTH_FORMS[state];
  return <StatusMark form={form} label={label} detail={reason} />;
}
