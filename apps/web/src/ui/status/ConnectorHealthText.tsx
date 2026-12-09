import type { ReactNode } from "react";
import type { ConnectorHealth } from "../../api";
import { formOf, StatusMark, type StatusTextSize } from "./StatusMark";

/** The connection states the kit draws: the API's health, plus a connection that is failing. */
export type ConnectionHealthState = ConnectorHealth | "failing";

type HealthForm = { label: string; form: "on" | "plain" | "attention" | "failure" };

const CONNECTED: HealthForm = { label: "Connected", form: "on" };
const NEEDS_ATTENTION: HealthForm = { label: "Needs attention", form: "attention" };

/**
 * Connection health is its own fact, never merged with coverage or a check result. A working
 * connection is on; a degraded or revoked one asks for attention in the warning tone, and a
 * failing one (access refused, unreachable, a failed probe) in the error tone. A connection
 * nobody set up is a plain word.
 */
export const CONNECTOR_HEALTH_FORMS: Record<ConnectionHealthState, HealthForm> = {
  not_configured: { label: "Not connected", form: "plain" },
  configured: CONNECTED,
  verified: CONNECTED,
  degraded: NEEDS_ATTENTION,
  revoked: NEEDS_ATTENTION,
  failing: { label: NEEDS_ATTENTION.label, form: "failure" },
};

export function ConnectorHealthText({ state, reason, size }: {
  state: ConnectionHealthState;
  reason?: ReactNode;
  size?: StatusTextSize;
}) {
  const { label, form }: HealthForm = formOf(CONNECTOR_HEALTH_FORMS, state);
  return <StatusMark form={form} label={label} detail={reason} size={size} />;
}
