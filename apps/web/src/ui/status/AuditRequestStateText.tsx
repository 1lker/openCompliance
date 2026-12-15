import { formOf, StatusMark } from "./StatusMark";

export type AuditRequestState = "open" | "in_review" | "submitted" | "returned" | "accepted" | "withdrawn";

type StateForm = { label: string; form: "plain" | "progress" | "attention" | "done" };

/**
 * Where an audit request stands. A request waiting on the organization is plain; one with an answer
 * waiting to be sent or decided is in progress; a returned answer asks for attention; an accepted
 * request is done and a withdrawn one is a plain fact. The audit team never sees `in_review`.
 */
export const AUDIT_REQUEST_STATE_FORMS: Record<AuditRequestState, StateForm> = {
  open: { label: "Open", form: "plain" },
  in_review: { label: "Answer ready to send", form: "progress" },
  submitted: { label: "Answered", form: "progress" },
  returned: { label: "Returned", form: "attention" },
  accepted: { label: "Accepted", form: "done" },
  withdrawn: { label: "Withdrawn", form: "plain" },
};

export function AuditRequestStateText({ state }: { state: AuditRequestState }) {
  const { label, form } = formOf(AUDIT_REQUEST_STATE_FORMS, state);
  return <StatusMark form={form} label={label} />;
}
