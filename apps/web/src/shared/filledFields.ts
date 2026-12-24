import type { FormEvent } from "react";
import { flushSync } from "react-dom";

/**
 * A password manager can fill a field without the event React listens for, so the page still thinks it is empty. Give
 * this to a form's `onSubmitCapture`: it takes what the named fields hold into state before `onSubmit` runs, whose
 * handler is then the one rendered with those values. Without it, the next render would empty the filled fields.
 */
export function takeFilledFields(event: FormEvent<HTMLFormElement>, fields: Record<string, (value: string) => void>): void {
  const { elements } = event.currentTarget;
  flushSync(() => {
    for (const [name, take] of Object.entries(fields)) {
      const field = elements.namedItem(name);
      if (field instanceof HTMLInputElement) take(field.value);
    }
  });
}
