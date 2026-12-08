import { expect, test } from "@playwright/test";
import { clickStageAction } from "./support/firstEngagementStageAction";

test("clickStageAction waits for a stale stage link href to refresh before clicking", async ({ page }) => {
  await page.route("**/stage-action-test", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: `<!doctype html>
        <html lang="en">
          <body>
            <section aria-label="Setup checklist">
              <ol>
                <li aria-label="Frameworks and scope">
                  <a id="stage-link" href="/frameworks">Activate a framework</a>
                </li>
              </ol>
            </section>
            <script>
              setTimeout(() => {
                const link = document.getElementById("stage-link");
                if (link) {
                  link.setAttribute("href", "/program-scope");
                  link.textContent = "Record program scope";
                }
              }, 200);
            </script>
          </body>
        </html>`,
    });
  });
  await page.route("**/frameworks", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: "<!doctype html><h1>Frameworks</h1>" });
  });
  await page.route("**/program-scope", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: "<!doctype html><h1>Program scope</h1>" });
  });

  await page.goto("/stage-action-test");
  await clickStageAction(page, "Frameworks and scope", /\/program-scope$/);
  await expect(page.getByRole("heading", { level: 1, name: "Program scope", exact: true })).toBeVisible();
});
