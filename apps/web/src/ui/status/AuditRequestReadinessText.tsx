import { formOf, StatusMark, type StatusTextSize } from "./StatusMark";

/** How ready the workspace's evidence is to answer a starter audit request; the server judges it. */
export type AuditRequestReadiness = "ready" | "due_soon" | "stale" | "missing" | "not_applicable" | "not_set_up";

type ReadinessForm = { label: string; form: "done" | "progress" | "attention" | "plain" };

/**
 * Ready is done; evidence due soon is in progress; missing or stale evidence asks someone to act; a request
 * whose items do not apply, or that no control covers yet, is a plain fact.
 */
export const AUDIT_REQUEST_READINESS_FORMS: Record<AuditRequestReadiness, ReadinessForm> = {
  ready: { label: "Evidence ready", form: "done" },
  due_soon: { label: "Evidence due soon", form: "progress" },
  stale: { label: "Evidence stale", form: "attention" },
  missing: { label: "Evidence missing", form: "attention" },
  not_applicable: { label: "Not applicable", form: "plain" },
  not_set_up: { label: "No control covers it", form: "plain" },
};

export function AuditRequestReadinessText({ readiness, size }: { readiness: AuditRequestReadiness; size?: StatusTextSize }) {
  const { label, form } = formOf(AUDIT_REQUEST_READINESS_FORMS, readiness);
  return <StatusMark form={form} label={label} size={size} />;
}
