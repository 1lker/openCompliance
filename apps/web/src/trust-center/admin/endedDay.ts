import type { TFunction } from "i18next";
import { todayUtcDate } from "../../shared/utcDate";

/** Says beside the last valid day of a document that it has passed, so a renewal doesn't keep the old day unseen. */
export function endedDayStatus(validUntil: string, t: TFunction<"trust-center">) {
  return validUntil && validUntil < todayUtcDate()
    ? { type: "warning" as const, message: t("document.validUntilPassed") }
    : undefined;
}
