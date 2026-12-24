import type { Revision } from "./api";

type Exercise = NonNullable<Revision["exercises"]>[number];

/** Whether a measured result is over its target, or null when either is missing. */
function isOver(measured: number | null | undefined, target: number | null | undefined): boolean | null {
  return measured == null || target == null ? null : measured > target;
}

/** The targets an exercise went over, against the targets the process has today. */
export function missedTargets({ details }: Revision, exercise: Exercise) {
  return {
    time: isOver(exercise.recoveryTimeMinutes, details?.recoveryTimeMinutes),
    point: isOver(exercise.recoveryPointMinutes, details?.recoveryPointMinutes),
  };
}

/** The newest exercise that measured something: a later one without a result says nothing about the targets. */
export function lastMeasuredExercise({ exercises }: Revision): Exercise | undefined {
  return exercises?.find(exercise => exercise.recoveryTimeMinutes != null || exercise.recoveryPointMinutes != null);
}

/** One word for an exercise: a target missed, every target the process has set measured and met, or neither. */
export function exerciseResult(record: Revision, exercise: Exercise): "missed" | "met" | null {
  const { time, point } = missedTargets(record, exercise);
  if (time || point) return "missed";
  const { recoveryTimeMinutes, recoveryPointMinutes } = record.details ?? {};
  const set = [...(recoveryTimeMinutes == null ? [] : [time]), ...(recoveryPointMinutes == null ? [] : [point])];
  return set.length > 0 && set.every(isMissed => isMissed === false) ? "met" : null;
}
