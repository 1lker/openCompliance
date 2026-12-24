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

/** One word for an exercise: any target missed, every measured one met, or nothing to compare. */
export function exerciseResult(record: Revision, exercise: Exercise): "missed" | "met" | null {
  const { time, point } = missedTargets(record, exercise);
  if (time || point) return "missed";
  return time === false || point === false ? "met" : null;
}
