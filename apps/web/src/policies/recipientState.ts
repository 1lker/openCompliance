import type { PolicyRecipientState } from "./transport";

const RECIPIENT_STATES: ReadonlySet<string> = new Set<PolicyRecipientState>([
  "pending",
  "acknowledged",
  "overdue",
  "excluded",
  "not_required",
]);

export function isPolicyRecipientState(value: unknown): value is PolicyRecipientState {
  return typeof value === "string" && RECIPIENT_STATES.has(value);
}
