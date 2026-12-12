import { expect, test } from "@playwright/test";
import { clickStageAction } from "./support/firstEngagementStageAction";

test("clickStageAction waits for a stale stage link href to refresh before clicking", async ({ page }) => {
  let visitedStaleHref = false;
  await page.route("**/stage-action-test", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: `<!doctype html>
        <html lang="en">
          <body>
            <section aria-label="Setup checklist">
              <ol>
                <li>
                  <span>Frameworks and scope</span>
                  <a id="stage-link" href="/frameworks">Activate a framework</a>
                </li>
              </ol>
            </section>
          </body>
        </html>`,
    });
  });
  await page.route("**/frameworks", async (route) => {
    visitedStaleHref = true;
    await route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: "<!doctype html><h1>Frameworks</h1>" });
  });
  await page.route("**/program-scope", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: "<!doctype html><h1>Program scope</h1>" });
  });

  await page.goto("/stage-action-test");
  const stageLink = page.locator("#stage-link");
  await expect(stageLink).toHaveAttribute("href", "/frameworks");

  let settled = false;
  const navigation = clickStageAction(page, "Frameworks and scope", /\/program-scope$/).finally(() => {
    settled = true;
  });
  navigation.catch(() => undefined);

  await expect(stageLink).toHaveAttribute("href", "/frameworks");
  await page.evaluate(
    () =>
      new Promise<void>((resolve) => {
        let remaining = 6;
        const step = () => {
          remaining -= 1;
          if (remaining <= 0) resolve();
          else requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
      }),
  );
  expect(settled).toBe(false);
  expect(visitedStaleHref).toBe(false);
  await expect(page).toHaveURL(/\/stage-action-test$/);
  await expect(stageLink).toHaveAttribute("href", "/frameworks");

  await page.evaluate(() => {
    const link = document.getElementById("stage-link");
    if (link) {
      link.setAttribute("href", "/program-scope");
      link.textContent = "Record program scope";
    }
  });

  await navigation;
  expect(visitedStaleHref).toBe(false);
  await expect(page.getByRole("heading", { level: 1, name: "Program scope", exact: true })).toBeVisible();
});
