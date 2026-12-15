import { expect, type Locator, type Page } from "@playwright/test";
import { waitForFiniteAnimations } from "./animations";

/** The three ways a person closes a form drawer. */
export const closers: Array<[string, (page: Page, drawer: Locator) => Promise<void>]> = [
  ["Escape", async (page) => { await page.keyboard.press("Escape"); }],
  ["the close button", async (_page, drawer) => { await drawer.getByRole("button", { name: "Close", exact: true }).first().click(); }],
  ["Cancel", async (_page, drawer) => { await drawer.getByRole("button", { name: "Cancel", exact: true }).click(); }],
];

export function discardDialog(page: Page) {
  return page.getByRole("alertdialog", { name: "Discard changes?" });
}

/** A drawer nothing was entered in closes at once, whichever way it is closed. */
export async function expectUntouchedClosesAtOnce(page: Page, open: () => Promise<Locator>) {
  await page.emulateMedia({ reducedMotion: "reduce" });
  try {
    for (const [, close] of closers) {
      const drawer = await open();
      await waitForFiniteAnimations(page);
      await close(page, drawer);
      await expect(drawer).toBeHidden();
      await expect(discardDialog(page)).toHaveCount(0);
    }
  } finally {
    await page.emulateMedia({ reducedMotion: "no-preference" }).catch(() => {});
  }
}

/**
 * Whichever way the drawer is closed, it asks first; `Keep editing` leaves it open with `kept` still true;
 * `Discard changes` closes it, and the drawer then opens clean. `change` is what the person did to the opened drawer.
 * With `drawerName`, the prompt must also say what is lost: `What you entered in <drawerName> will be lost.`
 */
export async function expectChangedAsksFirst(
  page: Page,
  open: () => Promise<Locator>,
  change: (drawer: Locator) => Promise<void>,
  kept: (drawer: Locator) => Promise<void>,
  drawerName?: string,
) {
  const discard = discardDialog(page);
  await page.emulateMedia({ reducedMotion: "reduce" });
  try {
    for (const [, close] of closers) {
      const drawer = await open();
      await waitForFiniteAnimations(page);
      await change(drawer);
      await close(page, drawer);
      await expect(discard).toBeVisible();
      if (drawerName) await expect(discard.getByText(`What you entered in ${drawerName} will be lost.`)).toBeVisible();
      await discard.getByRole("button", { name: "Keep editing" }).click();
      await expect(discard).toBeHidden();
      await expect(drawer).toBeVisible();
      await kept(drawer);
      await close(page, drawer);
      await discard.getByRole("button", { name: "Discard changes" }).click();
      await expect(drawer).toBeHidden();

      // What was entered is gone: the drawer opens as it did the first time and closes at once.
      const reopened = await open();
      await waitForFiniteAnimations(page);
      await page.keyboard.press("Escape");
      await expect(reopened).toBeHidden();
      await expect(discard).toHaveCount(0);
    }
  } finally {
    await page.emulateMedia({ reducedMotion: "no-preference" }).catch(() => {});
  }
}
