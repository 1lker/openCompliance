import type { Page } from "@playwright/test";

type ShiftRecord = { layoutShift: number };
type LayoutShiftEntry = PerformanceEntry & {
  value: number;
  hadRecentInput: boolean;
  sources?: ReadonlyArray<{ node: Node | null }>;
};

/**
 * Sums the layout shifts from now on as Cumulative Layout Shift counts them, leaving out shifts right after input.
 * The returned read waits two frames first, so a shift from the last render has been reported. Chromium only.
 * `within` counts only shifts of elements inside the first element it selects (a dialog over a page that is still
 * loading behind its scrim).
 */
export async function observeLayoutShift(page: Page, within?: string) {
  await page.evaluate((scope) => {
    const record = window as unknown as ShiftRecord;
    record.layoutShift = 0;
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries() as LayoutShiftEntry[]) {
        if (entry.hadRecentInput) continue;
        const container = scope ? document.querySelector(scope) : null;
        if (scope && !(entry.sources ?? []).some((source) => source.node && container?.contains(source.node))) continue;
        record.layoutShift += entry.value;
      }
    }).observe({ type: "layout-shift" });
  }, within);
  return () => page.evaluate(async () => {
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    await new Promise((resolve) => setTimeout(resolve, 0));
    return (window as unknown as ShiftRecord).layoutShift;
  });
}
