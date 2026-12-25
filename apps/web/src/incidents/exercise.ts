import { translate } from "../i18n/incidents-actions-registers";
import { formatMinutes } from "../shared/duration";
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

/**
 * What an exercise showed, in one sentence: the recovery target it missed with both figures, recovery time first, or that
 * it met every target it set. Nothing while a target has no measured result.
 */
export function exerciseResult(exercise: ExerciseRecord | null): string | undefined {
  if (!exercise) return undefined;
  const missed = ([["recoveryTimeMissed", exercise.recoveryTime], ["recoveryPointMissed", exercise.recoveryPoint]] as const)
    .find(([, result]) => result.met === false);
  if (missed) {
    const [key, { measuredMinutes, targetMinutes }] = missed;
    return measuredMinutes === null || targetMinutes === null ? undefined
      : translate(`incidentOutcome.${key}`, { measured: formatMinutes(measuredMinutes), target: formatMinutes(targetMinutes) });
  }
  const withTarget = [exercise.recoveryTime, exercise.recoveryPoint].filter(({ targetMinutes }) => targetMinutes !== null);
  return withTarget.length > 0 && withTarget.every(({ met }) => met === true) ? translate("incidentOutcome.targetsMet") : undefined;
}
