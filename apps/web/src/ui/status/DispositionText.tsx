import { translate } from "../../i18n/controlsFrameworks";
import type { OcIconName } from "../icons";
import { PersonNameText } from "../Person";
import { formOf, StatusMark } from "./StatusMark";
import type { StatusTextSize } from "./StatusMark";

export type Disposition =
  | "pending_review"
  | "follow_up_requested"
  | "accepted"
  | "exception_noted"
  | "follow_up_resolved";

/**
 * The product does not judge an auditor's conclusion. Work that still waits on someone is in
 * progress; a conclusion that closes the review well (accepted, follow-up resolved) is done; an
 * exception the auditor noted is a plain word with a note's mark: never the success mark a pass takes, and never the
 * dashed circle of a state that has not started.
 */
type DispositionForm = { label: string; form: "progress" | "done" } | { label: string; form: "plain"; icon: OcIconName };

export const DISPOSITION_FORMS: Record<Disposition, DispositionForm> = {
  pending_review: { get label() { return translate("pendingReview"); }, form: "progress" },
  follow_up_requested: { get label() { return translate("followUpRequested"); }, form: "progress" },
  accepted: { get label() { return translate("accepted"); }, form: "done" },
  exception_noted: { get label() { return translate("exceptionNoted"); }, form: "plain", icon: "oc:glyphNote" },
  follow_up_resolved: { get label() { return translate("followUpResolved"); }, form: "done" },
};

/** The disposition, then the reviewer's name when the record carries it: `Accepted · Daniel Okafor`. */
export function DispositionText({ disposition, reviewer, size }: { disposition: Disposition; reviewer?: string | null; size?: StatusTextSize }) {
  const entry = formOf(DISPOSITION_FORMS, disposition);
  const name = reviewer?.trim();
  return <StatusMark {...entry} size={size} detail={name ? <PersonNameText name={name} /> : undefined} />;
}
