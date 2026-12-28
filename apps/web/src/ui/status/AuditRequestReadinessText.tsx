import { translate as auditText } from "../../i18n/auditEngagements";
import { formOf, StatusMark, type StatusTextSize } from "./StatusMark";

/** How ready the workspace's evidence is to answer a starter audit request; the server judges it. */
export type AuditRequestReadiness = "ready" | "due_soon" | "stale" | "missing" | "not_applicable" | "not_set_up";

type ReadinessForm = { label: string; form: "done" | "progress" | "attention" | "plain" };

/**
 * Ready is done; evidence due soon is in progress; missing or stale evidence asks someone to act; a request
 * whose items do not apply, or that no control covers yet, is a plain fact.
 */
export const AUDIT_REQUEST_READINESS_FORMS: Record<AuditRequestReadiness, ReadinessForm> = {
  ready: { get label() { return auditText("states.readiness.ready"); }, form: "done" },
  due_soon: { get label() { return auditText("states.readiness.due_soon"); }, form: "progress" },
  stale: { get label() { return auditText("states.readiness.stale"); }, form: "attention" },
  missing: { get label() { return auditText("states.readiness.missing"); }, form: "attention" },
  not_applicable: { get label() { return auditText("states.readiness.not_applicable"); }, form: "plain" },
  not_set_up: { get label() { return auditText("states.readiness.not_set_up"); }, form: "plain" },
};

export function AuditRequestReadinessText({ readiness, size }: { readiness: AuditRequestReadiness; size?: StatusTextSize }) {
  const { label, form } = formOf(AUDIT_REQUEST_READINESS_FORMS, readiness);
  return readiness === "not_applicable"
    ? <StatusMark form="plain" icon="oc:notApplicable" label={label} size={size} />
    : <StatusMark form={form} label={label} size={size} />;
}
