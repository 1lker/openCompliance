import type { MouseEvent } from "react";

/** True for an unmodified primary-button click that has not already been handled. */
export function isPlainLinkClick(event: MouseEvent): boolean {
  return !event.defaultPrevented
    && event.button === 0
    && !event.metaKey
    && !event.ctrlKey
    && !event.shiftKey
    && !event.altKey;
}
