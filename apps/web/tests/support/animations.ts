import type { Page } from "@playwright/test";

// Waits for the finite CSS transitions and animations in flight, so an accessibility scan measures
// settled colors instead of a frame partway between two themes or button states. A finished
// transition can hand over to another one (a hover that ends under a focus change), so it keeps
// waiting until none is left. Only the test timeout bounds it, because finite animations end.
export async function waitForFiniteAnimations(page: Page) {
  await page.evaluate(async () => {
    const running = () =>
      document.getAnimations().filter((animation) =>
        animation.playState === "running" && Number.isFinite(animation.effect?.getComputedTiming().endTime),
      );
    for (let pending = running(); pending.length > 0; pending = running()) {
      await Promise.allSettled(pending.map((animation) => animation.finished));
    }
  });
}
