import { formatCount, translate } from "../i18n/incidents-actions-registers";
import type { ExerciseRecord, ExerciseScheduleState, ExerciseType, RecoveryResult } from "./types";

/** Display names of the exercise types, read at the point of use so they follow the language. */
export const EXERCISE_TYPE_LABELS: Record<ExerciseType, string> = {
  get tabletop() { return translate("exerciseType_tabletop"); },
  get technical_restore() { return translate("exerciseType_technical_restore"); },
  get failover() { return translate("exerciseType_failover"); },
};

/** Where an exercise type stands against its schedule, as the one word a schedule tile shows. */
export const SCHEDULE_STATE_LABELS: Record<ExerciseScheduleState, string> = {
  get not_scheduled() { return translate("notScheduled"); },
  get never_held() { return translate("neverHeld"); },
  get on_track() { return translate("onTrack"); },
  get due_soon() { return translate("dueSoon"); },
  get overdue() { return translate("scheduleOverdue"); },
};

/** Whole minutes as the largest two units that fit: `45 min`, `4 h`, `1 d 2 h`. */
export function formatMinutes(minutes: number): string {
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);
  const rest = minutes % 60;
  const parts: string[] = [];
  if (days > 0) parts.push(translate("durationDays", { total: formatCount(days) }));
  if (hours > 0) parts.push(translate("durationHours", { total: formatCount(hours) }));
  if (rest > 0 && days === 0) parts.push(translate("durationMinutes", { total: formatCount(rest) }));
  return parts.length > 0 ? parts.join(" ") : translate("durationMinutes", { total: formatCount(0) });
}

/** A target with neither a measured result nor a reason it was not measured: the exercise cannot close on it. */
export function isUnanswered(result: RecoveryResult): boolean {
  return result.targetMinutes !== null && result.measuredMinutes === null && result.notMeasuredReason === null;
}

/** What still keeps an exercise from closing, as the server checks it: the record, then an answer for each target. */
export function exerciseCloseBlocker(exercise: ExerciseRecord | null): "record" | "results" | null {
  if (!exercise) return "record";
  return isUnanswered(exercise.recoveryTime) || isUnanswered(exercise.recoveryPoint) ? "results" : null;
}

/** Whether a measured result is outside its target; such an exercise needs a corrective action to close. */
export function missedTarget(exercise: ExerciseRecord | null): boolean {
  return exercise?.recoveryTime.met === false || exercise?.recoveryPoint.met === false;
}
