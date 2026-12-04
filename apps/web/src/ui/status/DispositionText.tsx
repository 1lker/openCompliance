import { formOf, StatusMark } from "./StatusMark";

export type Disposition =
  | "pending_review"
  | "follow_up_requested"
  | "accepted"
  | "exception_noted"
  | "follow_up_resolved";

/**
 * A reviewer's conclusion carries no tone: the product does not colour an auditor's
 * judgement. Work that still waits on someone is in progress; a recorded conclusion is done.
 */
type DispositionForm = { label: string; form: "progress" | "done" | "plain" };

export const DISPOSITION_FORMS: Record<Disposition, DispositionForm> = {
  pending_review: { label: "Pending review", form: "progress" },
  follow_up_requested: { label: "Follow-up requested", form: "progress" },
  accepted: { label: "Accepted", form: "done" },
  exception_noted: { label: "Exception noted", form: "done" },
  follow_up_resolved: { label: "Follow-up resolved", form: "done" },
};

/** The disposition, then the reviewer's name when the record carries it: `Accepted · Daniel Okafor`. */
export function DispositionText({ disposition, reviewer }: { disposition: Disposition; reviewer?: string | null }) {
  const { label, form }: DispositionForm = formOf(DISPOSITION_FORMS, disposition);
  const name = reviewer?.trim();
  return <StatusMark form={form} label={label} detail={name || undefined} />;
}
