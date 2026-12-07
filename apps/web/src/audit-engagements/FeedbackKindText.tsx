import { Text } from "@astryxdesign/core/Text";
import { DISPOSITION_FORMS, DispositionText } from "../ui/status/DispositionText";
import type { AuditFeedbackKind, RecordedDisposition } from "./types";

const FEEDBACK_KINDS: Record<AuditFeedbackKind, string> = {
  disposition: "Disposition",
  follow_up: "Follow-up question",
  response: "Response",
  resolution: "Follow-up resolved",
};

/** Plain-text summary of a feedback entry's outcome or kind, used for accessible action labels. */
export function feedbackEntryLabel(kind: AuditFeedbackKind, disposition?: RecordedDisposition | null): string {
  if (kind === "disposition" && disposition) return DISPOSITION_FORMS[disposition].label;
  return FEEDBACK_KINDS[kind];
}

/**
 * First layer of a feedback entry: the recorded outcome with its status mark where one applies,
 * or the plain event kind with no bold run-in label.
 */
export function FeedbackKindText({ kind, disposition }: {
  kind: AuditFeedbackKind;
  disposition?: RecordedDisposition | null;
}) {
  if (kind === "disposition" && disposition) return <DispositionText disposition={disposition} />;
  if (kind === "resolution") return <DispositionText disposition="follow_up_resolved" />;
  return <Text type="body">{FEEDBACK_KINDS[kind]}</Text>;
}
