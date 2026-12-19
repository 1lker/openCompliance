import { translate as auditText } from "../../i18n/auditEngagements";
import { formOf, StatusMark } from "./StatusMark";

export type AuditRequestState = "open" | "in_review" | "submitted" | "returned" | "accepted" | "withdrawn";

type StateForm = { label: string; form: "plain" | "progress" | "attention" | "done" };

/**
 * Where an audit request stands. A request waiting on the organization is plain; one with an answer
 * waiting to be sent or decided is in progress; a returned answer asks for attention; an accepted
 * request is done and a withdrawn one is a plain fact. The audit team never sees `in_review`.
 */
export const AUDIT_REQUEST_STATE_FORMS: Record<AuditRequestState, StateForm> = {
  open: { get label() { return auditText("states.request.open"); }, form: "plain" },
  in_review: { get label() { return auditText("states.request.in_review"); }, form: "progress" },
  submitted: { get label() { return auditText("states.request.submitted"); }, form: "progress" },
  returned: { get label() { return auditText("states.request.returned"); }, form: "attention" },
  accepted: { get label() { return auditText("states.request.accepted"); }, form: "done" },
  withdrawn: { get label() { return auditText("states.request.withdrawn"); }, form: "plain" },
};

export function AuditRequestStateText({ state }: { state: AuditRequestState }) {
  const { label, form } = formOf(AUDIT_REQUEST_STATE_FORMS, state);
  return <StatusMark form={form} label={label} />;
}
