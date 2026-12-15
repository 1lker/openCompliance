import type { Page } from "@playwright/test";

type ShiftRecord = { layoutShift: number };
type LayoutShiftEntry = PerformanceEntry & { value: number; hadRecentInput: boolean };

/**
 * Sums the layout shifts from now on as Cumulative Layout Shift counts them, leaving out shifts right after input.
 * The returned read waits two frames first, so a shift from the last render has been reported. Chromium only.
 */
export async function observeLayoutShift(page: Page) {
  await page.evaluate(() => {
    const record = window as unknown as ShiftRecord;
    record.layoutShift = 0;
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries() as LayoutShiftEntry[]) {
        if (!entry.hadRecentInput) record.layoutShift += entry.value;
      }
    }).observe({ type: "layout-shift" });
  });
  return () => page.evaluate(async () => {
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    await new Promise((resolve) => setTimeout(resolve, 0));
    return (window as unknown as ShiftRecord).layoutShift;
  });
}
