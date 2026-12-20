import { formatInlineCount, translate } from "../i18n/policiesRisksChecks";

export function reminderSummaryMessage(reminded: number, alreadyToday: number, suppressed: number, skippedClosed: number): string {
  const parts: string[] = [];
  if (reminded > 0) parts.push(translate("ack.queuedReminders", { count: reminded, value: formatInlineCount(reminded) }));
  if (alreadyToday > 0) parts.push(translate("ack.alreadyReminded", { value: formatInlineCount(alreadyToday) }));
  if (suppressed > 0) parts.push(translate("ack.noEmail", { value: formatInlineCount(suppressed) }));
  if (skippedClosed > 0) parts.push(translate("ack.alreadyClosed", { value: formatInlineCount(skippedClosed) }));
  return parts.length > 0 ? translate("ack.reminderSummary", { summary: parts.join(" · ") }) : translate("ack.noReminders");
}
