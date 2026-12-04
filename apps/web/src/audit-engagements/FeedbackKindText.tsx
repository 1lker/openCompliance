import { Text } from "@astryxdesign/core/Text";
import type { AuditFeedbackKind } from "./types";

const FEEDBACK_KINDS: Record<AuditFeedbackKind, string> = {
  disposition: "Disposition",
  follow_up: "Follow-up",
  response: "Response",
  resolution: "Resolution",
};

/** The kind of a feedback entry is a category, not a status, so it is plain text. */
export function FeedbackKindText({ kind }: { kind: AuditFeedbackKind }) {
  return <Text type="body" weight="semibold">{FEEDBACK_KINDS[kind]}</Text>;
}
