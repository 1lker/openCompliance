/**
 * The check a narrow screen's way back leaves, so the list that replaces it gives focus back to that check's row.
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
