import { FieldStatus } from "@astryxdesign/core/FieldStatus";
import type { InputStatus } from "@astryxdesign/core/Field";
import { useEffect, useRef, useState } from "react";

/** The first thing a form still needs: the field it belongs to and the sentence that says what to do. */
export type MissingInput<Field extends string> = readonly [field: Field, message: string];

/** The message on that field, in the shape a field's `status` takes. */
export type MissingStatus = InputStatus & { type: "error"; message: string };

/**
 * Keeps a form's main button on while something is missing (product owner, 23 Dec 2026): pressing it puts the message
 * under the first field that needs input instead of saving. Pass `showMissing` to the overlay's `onMissing` and
 * `missingStatus(field)` to the field's `status`; a field that takes no status shows it in a `MissingNote` after it.
 * What no field can fix (no permission, still loading, nothing to change) stays in the overlay's `disabledReason`.
 *
 * `formKey` names the form that is open, for a component that outlives it (its `isOpen`, or what it opened): a new value
 * clears the message, so a form never opens with one.
 */
export function useMissingInput<Field extends string>(missing: MissingInput<Field> | null | undefined, formKey?: unknown) {
  const [shownField, setShownField] = useState<Field | null>(null);
  const [shownKey, setShownKey] = useState(formKey);
  if (shownKey !== formKey) {
    setShownKey(formKey);
    setShownField(null);
  }
  return {
    /** Set only while something is missing. */
    showMissing: missing ? () => setShownField(missing[0]) : undefined,
    missingStatus: (field: Field): MissingStatus | undefined =>
      missing && missing[0] === field && shownField === field ? { type: "error", message: missing[1] } : undefined,
  };
}

/**
 * The message under a picker or a group of fields that takes no `status` of its own. For a long list of choices, place
 * it above the list, after the line that counts what is selected.
 *
 * Every press of the form's main button focuses the note itself: the form cannot tell which control of a picker or a
 * section would help, and the nearest one may be an optional field.
 */
export function MissingNote({ status }: { status: MissingStatus | undefined }) {
  const note = useRef<HTMLDivElement>(null);
  const message = status?.message;
  useEffect(() => {
    if (!message) return;
    // After the overlay moved focus here, which scrolls only as far as the edge.
    const frame = requestAnimationFrame(() => note.current?.scrollIntoView({ block: "center" }));
    return () => cancelAnimationFrame(frame);
  }, [message]);
  return message ? (
    <div ref={note} tabIndex={-1} data-oc-missing-note="true">
      <FieldStatus type="error" variant="detached" message={message} />
    </div>
  ) : null;
}
