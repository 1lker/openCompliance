import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Row = components["schemas"]["MemberRow"];
type Add = components["schemas"]["AddMember"];
const membersPath = /\/api\/members(?:\?|$)/;
const operator = { workspaceId: "members-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const owner: Row = {
  memberId: "owner", displayName: "Olivia Operator", contactEmail: "olivia@example.test", role: "operator",
  deactivatedAt: null, identityLinked: false, codeExpiresAt: null, lastSignedInAt: "2026-12-02T09:15:00Z",
};
const tester: Row = {
  ...owner, memberId: "tess", displayName: "Tess Tester", contactEmail: null, role: "tester", lastSignedInAt: null,
};
const former: Row = {
  ...owner, memberId: "rex", displayName: "Rex Reviewer", contactEmail: null, role: null,
  deactivatedAt: "2026-12-01T08:00:00Z", lastSignedInAt: "2026-11-30T10:00:00Z",
};
const code = "a".repeat(64);

async function mockSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function mockDirectory(page: Page, rows: Row[], writes: Array<{ path: string; body: unknown }> = []) {
  let members = [...rows];
  await page.route(membersPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Add = route.request().postDataJSON();
      writes.push({ path: "/api/members", body });
      const member: Row = { ...tester, memberId: body.newMemberId, displayName: body.displayName,
        contactEmail: body.contactEmail ?? null, role: body.role, codeExpiresAt: "2026-12-03T10:15:00Z" };
      members = [...members, member];
      return route.fulfill({ json: { access: operator, member, accessCode: { code, expiresAt: "2026-12-03T10:15:00Z" } } });
    }
    return route.fulfill({ json: { access: operator, signInMethod: "accessCode", members, nextAfter: null } });
  });
  await page.route(/\/api\/members\/[a-z0-9_-]+\/(role|deactivate|access-code)$/, (route) => {
    const url = new URL(route.request().url());
    const [, , , memberId, action] = url.pathname.split("/");
    const body = route.request().postDataJSON();
    writes.push({ path: url.pathname, body });
    const current = members.find((row) => row.memberId === memberId)!;
    if (memberId === "owner") return route.fulfill({ status: 409, json: { error: "last_operator" } });
    const member: Row = action === "role" ? { ...current, role: body.role }
      : action === "deactivate" ? { ...current, role: null, deactivatedAt: "2026-12-03T10:00:00Z" } : current;
    members = members.map((row) => row.memberId === memberId ? member : row);
    return route.fulfill({ json: { access: operator, member, accessCode: action === "access-code" ? { code, expiresAt: "2026-12-03T10:15:00Z" } : null } });
  });
}

async function openMenu(page: Page, name: string) {
  await page.getByRole("button", { name: `Actions for ${name}` }).click();
}

test("operators add a member and see the one-time code once", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, tester, former], writes);
  await page.goto("/?view=members");
  await expect(page.getByRole("heading", { name: "Members", exact: true, level: 1 })).toBeVisible();
  const table = page.getByRole("table", { name: "Workspace members" });
  await expect(table.getByText("Olivia Operator · You")).toBeVisible();
  await expect(table.getByText("Ended", { exact: true })).toBeVisible();
  await expect((await new AxeBuilder({ page }).include("main").analyze()).violations).toEqual([]);

  const addButton = page.getByRole("button", { name: "Add member", exact: true });
  await addButton.click();
  const dialog = page.getByRole("dialog", { name: "Add member" });
  await dialog.getByRole("button", { name: "Add member" }).click();
  await expect(dialog.getByRole("textbox", { name: /Display name/ })).toHaveAttribute("aria-invalid", "true");
  await expect(dialog.getByRole("textbox", { name: /Member ID/ })).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);

  await dialog.getByRole("textbox", { name: /Display name/ }).fill("Paula Participant");
  await dialog.getByRole("textbox", { name: /Member ID/ }).fill("paula");
  await dialog.getByRole("combobox", { name: /Role/ }).click();
  await page.getByRole("option", { name: "Participant" }).click();
  await dialog.getByRole("button", { name: "Add member" }).click();

  const codeDialog = page.getByRole("dialog", { name: "Sign-in code for Paula Participant" });
  await expect(codeDialog.getByText(code)).toBeVisible();
  await expect(codeDialog.getByRole("button", { name: "Copy sign-in code" })).toBeFocused();
  await expect(codeDialog.getByRole("button", { name: "Done" })).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(codeDialog).toBeVisible();
  expect(writes[0]).toEqual({ path: "/api/members", body: {
    workspaceId: operator.workspaceId, memberId: operator.memberId, newMemberId: "paula",
    displayName: "Paula Participant", contactEmail: null, role: "participant", oidcSubject: null,
  } });
  await codeDialog.getByRole("checkbox", { name: "I stored this sign-in code" }).check();
  await codeDialog.getByRole("button", { name: "Done" }).click();
  await expect(codeDialog).toBeHidden();
  await expect(page.getByText(code)).toHaveCount(0);
  await expect(table.getByText("Paula Participant")).toBeVisible();
});

test("operators change a role in place, deactivate with confirmation and see the last-operator refusal", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, tester], writes);
  await page.goto("/?view=members");

  await openMenu(page, "Tess Tester");
  await page.getByRole("menuitem", { name: "Change role" }).click();
  const roleDialog = page.getByRole("dialog", { name: "Change role for Tess Tester" });
  await roleDialog.getByRole("combobox", { name: /New role/ }).click();
  await page.getByRole("option", { name: "Operator" }).click();
  await roleDialog.getByRole("button", { name: "Change role" }).click();
  await expect(roleDialog).toBeHidden();
  expect(writes.at(-1)).toEqual({ path: "/api/members/tess/role", body: {
    workspaceId: operator.workspaceId, memberId: operator.memberId, role: "operator",
  } });

  await openMenu(page, "Tess Tester");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Deactivate Tess Tester?" });
  await confirm.getByRole("button", { name: "Cancel" }).click();
  expect(writes.filter((write) => write.path.endsWith("/deactivate"))).toHaveLength(0);
  await openMenu(page, "Tess Tester");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Deactivate member" }).click();
  await expect(page.getByRole("table").getByText("Ended", { exact: true })).toBeVisible();

  await openMenu(page, "Olivia Operator");
  await expect(page.getByRole("menuitem", { name: "Deactivate" })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Change role" }).click();
  const selfDialog = page.getByRole("dialog", { name: "Change role for Olivia Operator" });
  await selfDialog.getByRole("combobox", { name: /New role/ }).click();
  await page.getByRole("option", { name: "Tester" }).click();
  await selfDialog.getByRole("button", { name: "Change role" }).click();
  await expect(selfDialog.getByRole("alert")).toBeVisible();
  expect(writes.at(-1)?.path).toBe("/api/members/owner/role");
});

for (const role of ["reviewer", "tester", "participant"] as const) {
  test(`${role} sessions have no Members view`, async ({ page }) => {
    const access = { ...operator, memberId: "someone", role } satisfies WorkspaceAccess;
    await mockSession(page, access);
    let requested = false;
    await page.route(membersPath, (route) => {
      requested = true;
      return route.fulfill({ status: 403, json: { error: "operator_required" } });
    });
    await page.goto("/?view=members");
    await expect(page.getByRole("table", { name: "Workspace members" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Members", exact: true })).toHaveCount(0);
    expect(requested).toBe(false);
  });
}
