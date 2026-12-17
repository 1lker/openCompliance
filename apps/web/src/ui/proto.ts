// PROTOTYPE, not for merge: reads which readability option a screen draws.
export function protoVariant(key: string): string | null {
  try { return window.localStorage.getItem(key); } catch { return null; }
}
