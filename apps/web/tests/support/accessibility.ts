import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { waitForFiniteAnimations } from "./animations";

// Runs axe once the finite CSS transitions and animations have ended, so contrast and visibility are
// measured on settled styles, not on a frame partway between two states. Each caller picks its own
// rule tags and scope through `configure`.
export async function scanAccessibility(page: Page, configure: (axe: AxeBuilder) => AxeBuilder) {
  await waitForFiniteAnimations(page);
  return configure(new AxeBuilder({ page })).analyze();
}
