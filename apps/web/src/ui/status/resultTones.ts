import type { GroupTone } from "../layout/GroupMark";
import type { CheckResult } from "./CheckResultBadge";

/** A check's or test's result as the mark of its row or group. */
export const RESULT_TONES = {
  failed: "danger", insufficient_evidence: "gap", passed: "good", not_run: "idle", not_applicable: "idle",
} as const satisfies Record<CheckResult, GroupTone>;
