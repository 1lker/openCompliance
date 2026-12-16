import { translate } from "../i18n/auditEngagements";
import { Text } from "@astryxdesign/core/Text";
import { DISPOSITION_FORMS, DispositionText } from "../ui/status/DispositionText";
import type { AuditFeedbackKind, RecordedDisposition } from "./types";

function feedbackKinds(): Record<AuditFeedbackKind, string> {
  return {
    disposition: translate("disposition"),
    follow_up: translate("followUpQuestion"),
    response: translate("response"),
    resolution: translate("followUpResolved"),
  };
}

/** Plain-text summary of a feedback entry's outcome or kind, used for accessible action labels. */
export function feedbackEntryLabel(kind: AuditFeedbackKind, disposition?: RecordedDisposition | null): string {
  if (kind === "disposition" && disposition) return DISPOSITION_FORMS[disposition].label;
  return feedbackKinds()[kind];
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
  return <Text>{feedbackKinds()[kind]}</Text>;
}
