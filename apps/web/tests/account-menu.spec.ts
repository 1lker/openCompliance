import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { routeChecks } from "./support/checkRoutes";

type ExampleRoster = components["schemas"]["ExampleRoster"];

const exampleWorkspaceId = "approval-example";
const exampleOperator: WorkspaceAccess = {
  workspaceId: exampleWorkspaceId,
  memberId: "example-operator",
  role: "operator",
};
const regularOperator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};
const exampleRoster: ExampleRoster = {
  workspaceId: exampleWorkspaceId,
  members: [
    { memberId: "example-operator", displayName: "Priya Shah", role: "operator" },
    { memberId: "example-reviewer", displayName: "Daniel Okafor", role: "reviewer" },
    { memberId: "example-tester", displayName: "Lena Fischer", role: "tester" },
    { memberId: "example-participant", displayName: "Marco Alvarez", role: "participant" },
  ],
};

async function routeSignedInWorkspace(
  page: Page,
  access: WorkspaceAccess,
  options: { roster?: ExampleRoster | null } = {},
) {
  let currentAccess: WorkspaceAccess | null = access;
  let signOutCalls = 0;
  const switched: unknown[] = [];

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    if (route.request().method() === "DELETE") {
      signOutCalls += 1;
      currentAccess = null;
      return route.fulfill({ status: 204 });
    }
    return route.fulfill(currentAccess ? { json: currentAccess } : { status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/overview", (route) =>
    route.fulfill(
      currentAccess
        ? {
            json: {
              access: currentAccess,
              total: 0,
              passed: 0,
              failed: 0,
              insufficientEvidence: 0,
              tenantCount: 0,
              repositoryCount: 0,
              latestCheckedAt: null,
              recentChecks: [],
            },
          }
        : { status: 401, json: { error: "sign_in_required" } },
    ),
  );
  await page.route("**/api/my-work", (route) =>
    route.fulfill(
      currentAccess
        ? {
            json: {
              access: currentAccess,
              asOf: "2026-12-03T09:15:00Z",
              dueSoonDays: 7,
              groups: Object.fromEntries(
                ["overdue", "dueSoon", "upcoming", "waiting", "noDate"].map((key) => [
                  key,
                  { total: 0, items: [], nextCursor: null },
                ]),
              ),
            },
          }
        : { status: 401, json: { error: "sign_in_required" } },
    ),
  );
  await page.route("**/api/example/roster", (route) =>
    options.roster
      ? route.fulfill({ json: options.roster })
      : route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.route("**/api/example/session", (route) => {
    const body = route.request().postDataJSON() as { memberId?: string };
    switched.push(body);
    const next = options.roster?.members.find((member) => member.memberId === body.memberId);
    if (next && options.roster) {
      currentAccess = { workspaceId: options.roster.workspaceId, memberId: next.memberId, role: next.role };
    }
    return route.fulfill({ status: 204 });
  });

  return {
    get signOutCalls() {
      return signOutCalls;
    },
    switched,
  };
}

function isCompact(page: Page) {
  return (page.viewportSize()?.width ?? 1440) < 1024;
}

async function openAccountArea(page: Page): Promise<Locator> {
  if (!isCompact(page)) {
    const rail = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(rail).toBeVisible();
    return rail;
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

test.describe("account menu (IAN-332)", () => {
  test("opens from the rail dock with Switch role, Appearance, About and Sign out in the example workspace, with no separate dock buttons", { tag: "@matrix" }, async ({ page }) => {
    await routeSignedInWorkspace(page, exampleOperator, { roster: exampleRoster });
    await page.goto("/");

    const area = await openAccountArea(page);
    await expect(area.getByText("Example workspace", { exact: true })).toBeVisible();
    await expect(area.getByText(exampleWorkspaceId)).toHaveCount(0);
    await expect(area.getByText(exampleOperator.memberId)).toHaveCount(0);

    // Separate dock utility buttons are gone.
    for (const label of ["Switch role", "Appearance", "About", "Sign out"]) {
      await expect(area.getByRole("button", { name: label, exact: true })).toHaveCount(0);
    }

    const trigger = area.getByRole("button", { name: /Priya Shah/ });
    await expect(trigger).toBeVisible();
    await trigger.click();

    await expect(page.getByRole("menuitem", { name: "Switch role", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Appearance", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "About", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeVisible();

    await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
    await page.getByRole("menuitemradio", { name: "Dark", exact: true }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  });

  test("switches role from the account menu in the example workspace", { tag: "@narrow" }, async ({ page }) => {
    const state = await routeSignedInWorkspace(page, exampleOperator, { roster: exampleRoster });
    await page.goto("/");

    const area = await openAccountArea(page);
    await area.getByRole("button", { name: /Priya Shah/ }).click();
    await page.getByRole("menuitem", { name: "Switch role", exact: true }).click();

    const roleMenu = page.getByRole("menu", { name: "Switch role", exact: true });
    await expect(roleMenu.getByRole("menuitemradio")).toHaveCount(exampleRoster.members.length);
    await expect(roleMenu.getByRole("menuitemradio", { checked: true })).toContainText("Priya Shah");

    const navigation = page.waitForURL(/\/my-work$/);
    await roleMenu.getByRole("menuitemradio", { name: /Marco Alvarez/ }).click();
    await navigation;
    expect(state.switched).toEqual([{ memberId: "example-participant" }]);
    await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
    const nextArea = await openAccountArea(page);
    await expect(nextArea.getByRole("button", { name: /Marco Alvarez/ })).toBeVisible();
  });

  test("opens About from the account menu and returns focus to the trigger when closed", { tag: "@webkit" }, async ({ page }) => {
    await routeSignedInWorkspace(page, exampleOperator, { roster: exampleRoster });
    await page.goto("/");

    const area = await openAccountArea(page);
    const trigger = area.getByRole("button", { name: /Priya Shah/ });
    await expect(trigger).toBeVisible();
    await trigger.focus();
    await trigger.press("Enter");
    await page.getByRole("menuitem", { name: "About", exact: true }).click();

    const dialog = page.getByRole("dialog", { name: "About Open Compliance", exact: true });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("heading", { name: "Interface built with Astryx" })).toBeVisible();

    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
  });

  test("signs out from the account menu", { tag: "@narrow" }, async ({ page }) => {
    const state = await routeSignedInWorkspace(page, exampleOperator, { roster: exampleRoster });
    await page.goto("/");

    const area = await openAccountArea(page);
    await area.getByRole("button", { name: /Priya Shah/ }).click();
    await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();

    await expect(page.getByLabel("Access code")).toBeVisible();
    expect(state.signOutCalls).toBe(1);
  });

  test("shows the sign-out error banner when sign-out fails on both standard and screen-owned header views", async ({ page }) => {
    await routeSignedInWorkspace(page, regularOperator, { roster: null });
    await page.route(/\/api\/controls(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: regularOperator, controls: [], nextBefore: null, hasMore: false, owners: [] } }),
    );
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: regularOperator, packs: [], nextBefore: null } }),
    );
    await page.route(/\/api\/migrations(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: regularOperator,
          documentStorageAvailable: true,
          maxArchiveBytes: 8 * 1024 * 1024,
          maxEvidenceFileBytes: 8 * 1024 * 1024,
          allowedEvidenceTypes: ["application/pdf"],
          imports: [],
          nextBefore: null,
        },
      }),
    );
    let signOutAttempts = 0;
    await page.route("**/api/session", (route) => {
      if (route.request().method() === "DELETE") {
        signOutAttempts += 1;
        return route.fulfill({ status: 500, json: { error: "unavailable" } });
      }
      return route.fulfill({ json: regularOperator });
    });

    // Controls uses the standard shell header (hasOwnHeader = false); Migrations owns its page header (hasOwnHeader = true).
    // The pending view shows the same heading before the screen mounts, so wait for something only the loaded screen renders.
    for (const [path, heading, loadedAction] of [
      ["/controls", "Controls", null],
      ["/settings/import", "Import", "New import"],
    ] as const) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1, name: heading, exact: true })).toBeVisible();
      if (loadedAction) await expect(page.getByRole("button", { name: loadedAction, exact: true })).toBeVisible();
      await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
      await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);

      const area = await openAccountArea(page);
      await area.getByRole("button", { name: "Operator", exact: true }).click();
      await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();

      const alert = page.getByRole("alert").filter({ hasText: /\S/ });
      await expect(alert).toHaveCount(1);
      await expect(alert).toBeVisible();
      await expect(alert).toContainText(/sign out/i);
      await expect(page.getByRole("heading", { level: 1, name: heading, exact: true })).toBeVisible();
      await expect(page.getByLabel("Access code")).toHaveCount(0);
    }
    expect(signOutAttempts).toBe(2);
  });

  test("omits Switch role outside the example workspace while keeping Appearance, About and Sign out", async ({ page }) => {
    await routeSignedInWorkspace(page, regularOperator, { roster: null });
    await page.goto("/");

    const area = await openAccountArea(page);
    await expect(area.getByText("Example workspace", { exact: true })).toHaveCount(0);
    for (const label of ["Switch role", "Appearance", "About", "Sign out"]) {
      await expect(area.getByRole("button", { name: label, exact: true })).toHaveCount(0);
    }

    const trigger = area.getByRole("button", { name: "Operator", exact: true });
    await expect(trigger).toBeVisible();
    await trigger.click();

    await expect(page.getByRole("menuitem", { name: "Switch role", exact: true })).toHaveCount(0);
    await expect(page.getByRole("menuitem", { name: "Appearance", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "About", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeVisible();
  });

  test("opens from the collapsed rail with the same menu items and no separate dock buttons", { tag: "@webkit" }, async ({ page }) => {
    test.skip(isCompact(page), "The rail collapses only on a desktop-width screen.");
    await routeSignedInWorkspace(page, exampleOperator, { roster: exampleRoster });
    await page.goto("/");

    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();

    for (const label of ["Switch role", "Appearance", "About", "Sign out"]) {
      await expect(nav.getByRole("button", { name: label, exact: true })).toHaveCount(0);
    }

    const trigger = nav.getByRole("button", { name: /Priya Shah/ });
    await expect(trigger).toBeVisible();
    await trigger.focus();
    await trigger.press("Enter");

    await expect(page.getByRole("menuitem", { name: "Switch role", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Appearance", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "About", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeVisible();

    await page.getByRole("menuitem", { name: "About", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "About Open Compliance", exact: true });
    await expect(dialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
  });

  test("opens with Enter and Space, closes with Escape, and returns focus to its trigger", { tag: ["@narrow", "@webkit"] }, async ({ page }) => {
    await routeSignedInWorkspace(page, regularOperator, { roster: null });
    await page.goto("/");

    const area = await openAccountArea(page);
    const trigger = area.getByRole("button", { name: "Operator", exact: true });
    await expect(trigger).toBeVisible();

    await trigger.focus();
    await page.keyboard.press("Enter");
    await expect(trigger).toHaveAttribute("aria-expanded", "true");
    await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
    await expect(trigger).toBeFocused();

    await page.keyboard.press("Space");
    await expect(trigger).toHaveAttribute("aria-expanded", "true");
    await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
    await expect(trigger).toBeFocused();
  });

  test("keeps Appearance and About without identity or Sign out in the read-only shell", { tag: "@narrow" }, async ({ page }) => {
    await page.route("**/api/session", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await routeChecks(page, (route) => route.fulfill({ json: { checks: [] } }));

    await page.goto("/evidence");
    await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();

    const area = await openAccountArea(page);
    await expect(area.getByRole("button", { name: "Appearance", exact: true })).toBeVisible();
    await expect(area.getByRole("button", { name: "About", exact: true })).toBeVisible();
    await expect(area.getByRole("button", { name: "Sign out", exact: true })).toHaveCount(0);
    await expect(area.getByRole("button", { name: "Switch role", exact: true })).toHaveCount(0);

    await area.getByRole("button", { name: "About", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "About Open Compliance", exact: true });
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: "Close", exact: true }).click();
    await expect(dialog).toBeHidden();

    await area.getByRole("button", { name: "Appearance", exact: true }).click();
    await page.getByRole("menuitemradio", { name: "Dark", exact: true }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  });

  test("shows a preset operator's real role label in the account chip instead of generic Operator", async ({ page }) => {
    const complianceManager: WorkspaceAccess = {
      workspaceId: "northwind",
      memberId: "sam-manager",
      role: "operator",
      presets: ["compliance_manager"],
    };
    await routeSignedInWorkspace(page, complianceManager, { roster: null });
    await page.goto("/");

    const area = await openAccountArea(page);
    await expect(area.getByRole("button", { name: "Compliance manager", exact: true })).toBeVisible();
    await expect(area.getByRole("button", { name: "Operator", exact: true })).toHaveCount(0);

    const dualPresetOperator: WorkspaceAccess = {
      workspaceId: "northwind",
      memberId: "priya-shah",
      role: "operator",
      presets: ["administrator", "compliance_manager"],
    };
    await routeSignedInWorkspace(page, dualPresetOperator, { roster: null });
    await page.goto("/");
    await expect(area.getByRole("button", { name: "Administrator, Compliance manager", exact: true })).toBeVisible();
  });
});
