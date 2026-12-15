import type { FieldProblem } from "../ui/feedback";

/** The first failed check of a form that keeps one message per field, in the shape `useServerError` takes. */
export function firstProblem<Field extends string>(problems: Partial<Record<Field, string>>): FieldProblem<Field> | null {
  for (const [field, message] of Object.entries(problems) as [Field, string | undefined][]) {
    if (message) return { field, message };
  }
  return null;
}
