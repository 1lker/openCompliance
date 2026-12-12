import { PERSON_WHOLE_CLASS } from "../wholeUnits";
import { formOf, StatusMark } from "./StatusMark";

export type Disposition =
  | "pending_review"
  | "follow_up_requested"
  | "accepted"
  | "exception_noted"
  | "follow_up_resolved";

/**
 * The product does not judge an auditor's conclusion. Work that still waits on someone is in
 * progress; a conclusion that closes the review well (accepted, follow-up resolved) is done; an
 * exception the auditor noted is a plain word, never the success mark a pass takes.
 */
type DispositionForm = { label: string; form: "progress" | "done" | "plain" };

export const DISPOSITION_FORMS: Record<Disposition, DispositionForm> = {
  pending_review: { label: "Pending review", form: "progress" },
  follow_up_requested: { label: "Follow-up requested", form: "progress" },
  accepted: { label: "Accepted", form: "done" },
  exception_noted: { label: "Exception noted", form: "plain" },
  follow_up_resolved: { label: "Follow-up resolved", form: "done" },
};

/** The disposition, then the reviewer's name when the record carries it: `Accepted · Daniel Okafor`. */
export function DispositionText({ disposition, reviewer }: { disposition: Disposition; reviewer?: string | null }) {
  const { label, form }: DispositionForm = formOf(DISPOSITION_FORMS, disposition);
  const name = reviewer?.trim();
  return <StatusMark form={form} label={label} detail={name ? <span className={PERSON_WHOLE_CLASS}>{name}</span> : undefined} />;
}
