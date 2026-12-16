import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";

const workspaceId = "approval-example";
const operator = { workspaceId, memberId: "example-operator", role: "operator" } as const satisfies WorkspaceAccess;
const roster = {
  workspaceId,
  members: [
    { memberId: operator.memberId, displayName: "Priya Shah", role: "operator" },
  ],
};

async function routeOperatorWorkspace(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ json: roster }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route(/\/api\/members(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        signInMethod: "accessCode",
        nextAfter: null,
        totals: { needsAction: 0, active: 1, deactivated: 0 },
        members: [
          {
            memberId: operator.memberId,
            displayName: "Priya Shah",
            contactEmail: "priya@northwind.example",
            role: "operator",
            deactivatedAt: null,
            identityLinked: false,
            codeExpiresAt: null,
            lastSignedInAt: "2026-12-02T09:15:00Z",
            exampleRoster: false,
            standing: "active",
          },
        ],
      },
    }),
  );
  await page.route(/\/api\/workspace\/members(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }),
  );
}

const routeFailure = (page: Page) => page.getByRole("alert").filter({
  has: page.getByRole("heading", { level: 2, name: "Could not load this view" }),
});
const retryButton = (page: Page) => page.getByRole("main").getByRole("button", { name: "Retry", exact: true });

async function stampPageMarker(page: Page) {
  await page.evaluate(() => {
    (window as unknown as Record<string, unknown>).__ocScreenRetryMarker = "initial-document";
  });
}

async function readPageMarker(page: Page) {
  return page.evaluate(() => (window as unknown as Record<string, unknown>).__ocScreenRetryMarker ?? null);
}

test.describe("code-load Retry checks for unsaved changes before reloading", () => {
  test("with no unsaved changes, Retry reloads at once at the same address", async ({ page }) => {
    await routeOperatorWorkspace(page);
    let offline = true;
    let chunkReads = 0;
    let mainNavigations = 0;
    page.on("request", (request) => {
      if (request.isNavigationRequest() && request.frame() === page.mainFrame()) {
        mainNavigations += 1;
      }
    });
    await page.route(/\/assets\/MembersScreen-[^/]*\.js$/, (route) => {
      chunkReads += 1;
      return offline ? route.abort("internetdisconnected") : route.fallback();
    });

    await page.goto("/members");
    await expect(routeFailure(page)).toBeVisible();
    await stampPageMarker(page);

    // An open form with nothing edited does not block Retry.
    await page.getByRole("main").evaluate((main) => {
      const form = document.createElement("form");
      form.setAttribute("aria-label", "Draft note");
      const label = document.createElement("label");
      label.textContent = "Note ";
      const input = document.createElement("input");
      input.name = "note";
      label.appendChild(input);
      form.appendChild(label);
      main.appendChild(form);
    });

    const navigationsBeforeRetry = mainNavigations;
    offline = false;
    await retryButton(page).click();

    await expect(page.getByRole("alertdialog")).toHaveCount(0);
    await expect(routeFailure(page)).toHaveCount(0);
    await expect(page.getByRole("heading", { level: 1, name: "Members" })).toBeVisible();
    await expect(page).toHaveURL(/\/settings\/members$/);
    await expect.poll(() => mainNavigations).toBeGreaterThan(navigationsBeforeRetry);
    await expect.poll(() => chunkReads).toBeGreaterThan(1);
    expect(await readPageMarker(page)).toBeNull();
  });

  test("with unsaved changes in an open form, Retry asks first, staying keeps the input, and confirming reloads", async ({ page }) => {
    await routeOperatorWorkspace(page);
    let offline = true;
    let mainNavigations = 0;
    page.on("request", (request) => {
      if (request.isNavigationRequest() && request.frame() === page.mainFrame()) {
        mainNavigations += 1;
      }
    });
    await page.route(/\/assets\/MembersScreen-[^/]*\.js$/, (route) =>
      offline ? route.abort("internetdisconnected") : route.fallback(),
    );

    await page.goto("/members");
    await expect(routeFailure(page)).toBeVisible();
    await stampPageMarker(page);

    // Mount an open non-modal drawer containing a form below the error banner so Retry remains directly clickable.
    await page.getByRole("main").evaluate((main) => {
      const drawer = document.createElement("dialog");
      drawer.open = true;
      drawer.style.position = "static";
      drawer.setAttribute("aria-label", "Add member");
      const form = document.createElement("form");
      const label = document.createElement("label");
      label.textContent = "Display name ";
      const input = document.createElement("input");
      input.name = "displayName";
      label.appendChild(input);
      form.appendChild(label);
      drawer.appendChild(form);
      main.appendChild(drawer);
    });

    const nameField = page.getByRole("textbox", { name: "Display name" });
    await nameField.fill("Daniel Okafor");
    await expect(nameField).toHaveValue("Daniel Okafor");

    const navigationsBeforeRetry = mainNavigations;
    await retryButton(page).click();

    // Retry opens a confirmation dialog naming the open drawer instead of reloading.
    const confirm = page.getByRole("alertdialog");
    await expect(confirm).toBeVisible();
    await expect(confirm).toContainText("Add member");
    expect(mainNavigations).toBe(navigationsBeforeRetry);
    expect(await readPageMarker(page)).toBe("initial-document");

    // Choosing to stay closes the prompt, does not reload, and keeps the typed input.
    await confirm.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(confirm).toHaveCount(0);
    expect(mainNavigations).toBe(navigationsBeforeRetry);
    expect(await readPageMarker(page)).toBe("initial-document");
    await expect(nameField).toHaveValue("Daniel Okafor");

    // Pressing Escape also stays without losing input.
    await retryButton(page).click();
    await expect(confirm).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(confirm).toHaveCount(0);
    expect(await readPageMarker(page)).toBe("initial-document");
    await expect(nameField).toHaveValue("Daniel Okafor");

    // Confirming reloads the page at the same address once the connection returns.
    await retryButton(page).click();
    await expect(confirm).toBeVisible();
    offline = false;
    await confirm.getByRole("button", { name: "Reload page", exact: true }).click();

    await expect(routeFailure(page)).toHaveCount(0);
    await expect(page.getByRole("heading", { level: 1, name: "Members" })).toBeVisible();
    await expect(page).toHaveURL(/\/settings\/members$/);
    await expect.poll(() => mainNavigations).toBeGreaterThan(navigationsBeforeRetry);
    expect(await readPageMarker(page)).toBeNull();
  });

  test("clearing unsaved input or discarding a form drawer lets Retry reload at once", async ({ page }) => {
    await routeOperatorWorkspace(page);
    let offline = true;
    await page.route(/\/assets\/MembersScreen-[^/]*\.js$/, (route) =>
      offline ? route.abort("internetdisconnected") : route.fallback(),
    );

    // Open a real FormDrawer, make it dirty, discard it, then navigate to a route whose code fails to load:
    // no stale dirty state remains from the closed FormDrawer.
    await page.goto("/controls");
    await expect(page.getByRole("heading", { level: 2, name: "No controls yet" })).toBeVisible();
    await page.getByRole("button", { name: "New control", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "New control", exact: true });
    await expect(drawer).toBeVisible();
    await drawer.getByRole("textbox").first().fill("Unsaved control title");
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(drawer).toBeHidden();

    await page.getByRole("navigation", { name: "Workspace navigation", exact: true })
      .getByRole("link", { name: "Settings", exact: true })
      .click();
    await page.getByRole("navigation", { name: "Settings sections", exact: true })
      .getByRole("link", { name: "Members", exact: true })
      .click();
    await expect(routeFailure(page)).toBeVisible();

    // Type into an open form, then clear it back to its initial value: Retry reloads at once.
    await page.getByRole("main").evaluate((main) => {
      const form = document.createElement("form");
      form.setAttribute("aria-label", "Draft note");
      const label = document.createElement("label");
      label.textContent = "Note ";
      const input = document.createElement("input");
      input.name = "note";
      label.appendChild(input);
      form.appendChild(label);
      main.appendChild(form);
    });
    const noteField = page.getByRole("textbox", { name: "Note" });
    await noteField.fill("Temporary text");
    await noteField.fill("");

    offline = false;
    await retryButton(page).click();
    await expect(page.getByRole("alertdialog")).toHaveCount(0);
    await expect(routeFailure(page)).toHaveCount(0);
    await expect(page.getByRole("heading", { level: 1, name: "Members" })).toBeVisible();
    await expect(page).toHaveURL(/\/settings\/members$/);
  });
});
