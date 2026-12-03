import type { Page } from "@playwright/test";

// Waits for the finite CSS transitions and animations in flight, so an accessibility scan measures
// settled colors instead of a frame partway between two themes or button states.
export async function waitForFiniteAnimations(page: Page) {
  await page.evaluate(async () => {
    const running = document.getAnimations().filter((animation) =>
      animation.playState === "running" && Number.isFinite(animation.effect?.getComputedTiming().endTime),
    );
    await Promise.allSettled(running.map((animation) => animation.finished));
  });
}
