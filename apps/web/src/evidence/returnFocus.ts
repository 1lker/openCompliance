/**
 * The row a check's way back leaves (its check ID, or the shared item's key), so the list gives focus back to it.
 * Kept outside React: the list may mount again after the navigation back.
 */
let pendingCheckId: string | undefined;

export function rememberReturnFocus(checkId: string): void {
  pendingCheckId = checkId;
}

export function pendingReturnFocus(): string | undefined {
  return pendingCheckId;
}

export function clearReturnFocus(): void {
  pendingCheckId = undefined;
}
