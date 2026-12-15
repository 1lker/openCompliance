import { expect, type Locator, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";

/**
 * A save the server refuses with 403, then with 401 once the session ended, and accepts once the member signed in
 * again. Call it after the spec's own session reply, which it replaces; route the save through `answer`, then `run` the
 * journey from an open drawer that holds the typed input.
 */
export async function refusedSave(page: Page, access: WorkspaceAccess) {
  const state = { answer: 403 as 403 | 401 | "save", signedIn: true, sessionReads: 0 };
  /** The body of every save the server received, refused ones included. */
  const bodies: unknown[] = [];
  await page.route("**/api/session", (route) => {
    state.sessionReads += 1;
    return state.signedIn
      ? route.fulfill({ json: access })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });

  /** Returns focus to the tab until the background check reads the session once more. */
  async function checkSessionOnce() {
    const before = state.sessionReads;
    await expect.poll(async () => {
      if (state.sessionReads === before) await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      return state.sessionReads;
    }).toBeGreaterThan(before);
  }

  return {
    bodies,
    /** Answers a save as the journey stands: refused with 403 or 401, or handed to `save`. */
    async answer(route: Route, save: () => Promise<void>) {
      const request = route.request();
      bodies.push(request.headers()["content-type"]?.includes("json") ? request.postDataJSON() : request.postData());
      if (state.answer === 403) return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      if (state.answer === 401) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
      return save();
    },
    /** Saves three times from the open drawer; each refusal keeps it with what was typed, and the third save closes it. */
    async run({ drawer, submit, expectKept }: {
      drawer: Locator;
      submit: () => Promise<void>;
      expectKept: () => Promise<void>;
    }) {
      const refusal = drawer.locator("form").locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });
      const viewUnavailable = page.getByRole("heading", { name: "View unavailable", exact: true });
      const signIn = page.getByLabel("Sign-in link or code");
      const start = bodies.length;

      state.answer = 403;
      await submit();
      await expect.poll(() => bodies.length).toBe(start + 1);
      await expect(refusal).toBeVisible();
      await expectKept();
      await expect(viewUnavailable).toHaveCount(0);

      // The session ended before the retry.
      state.signedIn = false;
      state.answer = 401;
      await submit();
      await expect.poll(() => bodies.length).toBe(start + 2);
      await expect(refusal).toBeVisible();
      await expectKept();
      await expect(signIn).toHaveCount(0);
      // A background check finds the session ended; the drawer that holds the refused save stays. A check already
      // running ignores focus, so the second one starts after the first one's answer was applied.
      await checkSessionOnce();
      await checkSessionOnce();
      await expectKept();
      await expect(signIn).toHaveCount(0);

      // Signed in again in another tab.
      state.signedIn = true;
      state.answer = "save";
      await submit();
      await expect(drawer).toBeHidden();
      expect(bodies).toHaveLength(start + 3);
      await expect(signIn).toHaveCount(0);
      await expect(viewUnavailable).toHaveCount(0);
    },
    /**
     * Refuses one save with 403, then closes the drawer without a retry: closing is the only way the refusal reaches
     * the screen, which then says the view is unavailable.
     */
    async runClose({ drawer, submit, expectKept }: {
      drawer: Locator;
      submit: () => Promise<void>;
      expectKept: () => Promise<void>;
    }) {
      const refusal = drawer.locator("form").locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });
      const viewUnavailable = page.getByRole("heading", { name: "View unavailable", exact: true });
      const start = bodies.length;
      state.answer = 403;
      await submit();
      await expect.poll(() => bodies.length).toBe(start + 1);
      await expect(refusal).toBeVisible();
      await expectKept();
      await expect(viewUnavailable).toHaveCount(0);

      await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
      const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
      // A drawer whose input changed asks first; an untouched one just closes.
      await discard.or(viewUnavailable).first().waitFor();
      if (await discard.isVisible()) await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
      await expect(drawer).toBeHidden();
      await expect(viewUnavailable).toBeVisible();
      expect(bodies).toHaveLength(start + 1);
    },
  };
}
