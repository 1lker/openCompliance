import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { EMAIL_MAX } from "../src/shared/limits";
import { scanAccessibility } from "./support/accessibility";
import { deactivatedFold, listedMember, memberCursor, memberDirectory, memberList, showDeactivated, type MemberFixture } from "./support/memberList";
import { chosenPerson, memberPage } from "./support/personPicker";
import { dismissToasts, notifications } from "./support/toast";

type Row = MemberFixture;
type Add = components["schemas"]["AddMember"];
type OwnedGroup = components["schemas"]["OwnedWorkGroup"];
const membersPath = /\/api\/members(?:\?|$)/;
const operator = { workspaceId: "members-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
/** An operator who manages members and holds no other preset: no control ownership and no assignment picker. */
const administrator = {
  ...operator,
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
} satisfies WorkspaceAccess;
const owner: Row = {
  memberId: "owner", displayName: "Olivia Operator", contactEmail: "olivia@example.test", role: "operator",
  presets: ["administrator", "compliance_manager"],
  deactivatedAt: null, identityLinked: false, codeExpiresAt: null, lastSignedInAt: "2026-12-02T09:15:00Z",
  exampleRoster: false, secondFactor: null,
};
const tester: Row = {
  ...owner, memberId: "tess", displayName: "Tess Tester", contactEmail: null, role: "tester", presets: [], lastSignedInAt: null,
};
const omar: Row = {
  ...owner, memberId: "omar", displayName: "Omar Haddad", contactEmail: null, presets: ["control_owner"], lastSignedInAt: null,
};
const former: Row = {
  ...owner, memberId: "rex", displayName: "Rex Reviewer", contactEmail: null, role: null, presets: [],
  deactivatedAt: "2026-12-01T08:00:00Z", lastSignedInAt: "2026-11-30T10:00:00Z",
};
const code = "a".repeat(64);
const requestId = expect.stringMatching(/^[a-z0-9_-]{1,64}$/);

async function mockSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

function mockGeneratedId(body: Add): string {
  if (body.newMemberId) return body.newMemberId;
  const source = body.contactEmail?.split("@")[0] || body.displayName;
  const slug = source
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "")
    .slice(0, 64);
  return slug || "member";
}

async function mockDirectory(
  page: Page,
  rows: Row[],
  writes: Array<{ path: string; body: unknown }> = [],
  failures: { deactivate?: number; vanished?: string } = {},
  owned: Record<string, OwnedGroup[]> = {},
) {
  let members = [...rows];
  await page.route(/\/api\/members\/[a-z0-9_-]+\/owned-work(?:\?|$)/, (route) => {
    const memberId = new URL(route.request().url()).pathname.split("/")[3] ?? "";
    const groups = owned[memberId] ?? [];
    const role = new URL(route.request().url()).searchParams.get("role");
    return route.fulfill({ json: { access: operator, memberId, groups: groups.map((group) => ({
      ...group, memberMayOwn: role === null || (role === "participant" && group.kind === "evidence_request"),
    })) } });
  });
  await page.route(/\/api\/members\/[a-z0-9_-]+\/handover$/, (route) => {
    const url = new URL(route.request().url());
    const body = route.request().postDataJSON() as {
      assignments: Array<{ kind: string; id?: string; parentId?: string; ownerMemberId: string }>;
      memberChange?: { action: "deactivate" | "change_role"; role?: Row["role"]; presets?: Row["presets"] };
    };
    writes.push({ path: url.pathname, body });
    const memberId = url.pathname.split("/")[3] ?? "";
    // An item's own assignment wins over its group's.
    const moved = (owned[memberId] ?? []).flatMap((group) => group.items.flatMap((item) => {
      const assignment = body.assignments.find((entry) => entry.kind === group.kind && entry.id === item.id)
        ?? body.assignments.find((entry) => entry.kind === group.kind && entry.id === undefined);
      return assignment ? [{
        kind: group.kind, id: item.id, ...(item.parentId ? { parentId: item.parentId } : {}), ownerMemberId: assignment.ownerMemberId,
      }] : [];
    }));
    owned[memberId] = (owned[memberId] ?? []).map((group) => {
      const items = group.items.filter((item) => !moved.some((entry) => entry.kind === group.kind && entry.id === item.id));
      return { ...group, items, total: group.total - (group.items.length - items.length) };
    }).filter((group) => group.total > 0);
    const current = members.find((row) => row.memberId === memberId);
    const change = body.memberChange;
    const member: Row | null = !change || !current ? null
      : change.action === "deactivate" ? { ...current, role: null, presets: [], deactivatedAt: "2026-12-03T10:00:00Z" }
        : { ...current, role: change.role ?? current.role, presets: change.presets ?? current.presets };
    if (member) members = members.map((row) => row.memberId === memberId ? member : row);
    return route.fulfill({ status: 201, json: { access: operator, handedOver: moved, skipped: [], member: member && listedMember(member) } });
  });
  let deactivateFailures = failures.deactivate ?? 0;
  let vanished = failures.vanished;
  await page.route(membersPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Add = route.request().postDataJSON();
      writes.push({ path: "/api/members", body });
      const member: Row = { ...tester, memberId: mockGeneratedId(body), displayName: body.displayName,
        contactEmail: body.contactEmail ?? null, role: body.role, presets: body.presets ?? [], codeExpiresAt: "2026-12-03T10:15:00Z" };
      members = [...members, member];
      return route.fulfill({ json: { access: operator, member: listedMember(member), accessCode: { code, expiresAt: "2026-12-03T10:15:00Z" } } });
    }
    return route.fulfill({ json: memberDirectory(operator, members) });
  });
  await page.route(/\/api\/members\/[a-z0-9_-]+\/(role|deactivate|access-code)$/, (route) => {
    const url = new URL(route.request().url());
    const [, , , memberId, action] = url.pathname.split("/");
    const body = route.request().postDataJSON();
    writes.push({ path: url.pathname, body });
    const current = members.find((row) => row.memberId === memberId)!;
    if (memberId === "owner") return route.fulfill({ status: 409, json: { error: "last_operator" } });
    if (memberId === vanished) {
      vanished = undefined;
      members = members.map((row) => row.memberId === memberId
        ? { ...row, role: null, deactivatedAt: "2026-12-03T09:30:00Z" } : row);
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    if (action === "deactivate" && deactivateFailures > 0) {
      deactivateFailures -= 1;
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    const member: Row = action === "role" ? { ...current, role: body.role, presets: body.presets ?? current.presets }
      : action === "deactivate" ? { ...current, role: null, deactivatedAt: "2026-12-03T10:00:00Z" } : current;
    members = members.map((row) => row.memberId === memberId ? member : row);
    return route.fulfill({ json: { access: operator, member: listedMember(member), accessCode: action === "access-code" ? { code, expiresAt: "2026-12-03T10:15:00Z" } : null } });
  });
}

async function openMenu(page: Page, name: string) {
  await page.getByRole("button", { name: `Actions for ${name}` }).click();
}

test("operators add a member without typing an ID and see the one-time code once", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, tester, former], writes);
  await page.goto("/?view=members");
  await expect(page.getByRole("heading", { name: "Members", exact: true, level: 1 })).toBeVisible();
  const table = memberList(page);
  const selfRow = table.getByRole("row").filter({ hasText: "Olivia Operator" });
  await expect(selfRow.getByRole("link", { name: "Olivia Operator", exact: true })).toBeVisible();
  await expect(selfRow.getByText("You", { exact: true })).toBeVisible();
  await showDeactivated(page);
  await expect(table.locator('[data-status-form="plain"]').filter({ hasText: /^Ended/ }).first()).toBeVisible();
  const scan = await scanAccessibility(page, (axe) =>
    axe.include("#astryx-app-shell-main").withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]));
  expect(scan.violations).toEqual([]);

  const addButton = page.getByRole("button", { name: "Add member", exact: true });
  await addButton.click();
  const dialog = page.getByRole("dialog", { name: "Add member" });
  await expect(dialog.getByRole("textbox", { name: /Member ID/i })).toHaveCount(0);
  await dialog.getByRole("button", { name: "Add member" }).click();
  await expect(dialog.getByRole("textbox", { name: /Display name/ })).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);

  await dialog.getByRole("textbox", { name: /Display name/ }).fill("Paula Participant");
  await dialog.getByRole("combobox", { name: /Role/ }).click();
  await page.getByRole("option", { name: "Participant" }).click();
  await dialog.getByRole("button", { name: "Add member" }).click();

  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Paula Participant" });
  await expect(codeDialog.getByText(code)).toBeVisible();
  await expect(codeDialog.getByRole("button", { name: "Copy link" })).toBeFocused();
  await expect(codeDialog.getByRole("button", { name: "Done" })).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(codeDialog).toBeVisible();
  expect(writes[0]).toEqual({ path: "/api/members", body: {
    workspaceId: operator.workspaceId, memberId: operator.memberId,
    displayName: "Paula Participant", contactEmail: null, role: "participant", oidcSubject: null, requestId,
  } });
  expect("newMemberId" in (writes[0]!.body as Record<string, unknown>)).toBe(false);
  await codeDialog.getByRole("checkbox", { name: "I copied this link" }).check();
  await codeDialog.getByRole("button", { name: "Done" }).click();
  await expect(codeDialog).toBeHidden();
  await expect(page.getByText(code)).toHaveCount(0);
  await expect(table.getByText("Paula Participant")).toBeVisible();
  await expect(addButton).toBeFocused();
});

test("operators add an operator with the permissions they choose", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, tester], writes);
  await page.goto("/?view=members");
  const table = memberList(page);
  await page.getByRole("button", { name: "Add member", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add member" });
  await expect(dialog.getByRole("checkbox")).toHaveCount(0);
  await dialog.getByRole("textbox", { name: /Display name/ }).fill("Omar Haddad");
  await dialog.getByRole("combobox", { name: /Role/ }).click();
  await page.getByRole("option", { name: "Operator" }).click();
  await expect(dialog.getByRole("checkbox", { name: /Administrator/ })).not.toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: /Compliance manager/ })).not.toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: /Contributor/ })).toBeChecked();
  await dialog.getByRole("checkbox", { name: /Contributor/ }).uncheck();
  await dialog.getByRole("button", { name: "Add member" }).click();
  expect(writes).toHaveLength(0);
  await dialog.getByRole("checkbox", { name: /Control owner/ }).check();
  await dialog.getByRole("checkbox", { name: /Approver/ }).check();
  await dialog.getByRole("button", { name: "Add member" }).click();
  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Omar Haddad" });
  await expect(codeDialog).toBeVisible();
  expect(writes[0]).toEqual({ path: "/api/members", body: {
    workspaceId: operator.workspaceId, memberId: operator.memberId,
    displayName: "Omar Haddad", contactEmail: null, role: "operator", presets: ["control_owner", "approver"], oidcSubject: null, requestId,
  } });
  expect("newMemberId" in (writes[0]!.body as Record<string, unknown>)).toBe(false);
  await codeDialog.getByRole("checkbox", { name: "I copied this link" }).check();
  await codeDialog.getByRole("button", { name: "Done" }).click();
  await expect(table.getByRole("row").filter({ hasText: "Omar Haddad" }).getByText("Control owner, Approver", { exact: true })).toBeVisible();
});

test("adding an operator without changing the default permissions grants no admin permission", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, tester], writes);
  await page.goto("/?view=members");
  const table = memberList(page);

  await page.getByRole("button", { name: "Add member", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add member" });
  await expect(dialog.getByRole("textbox", { name: /Display name/ })).toBeFocused();
  await dialog.getByRole("textbox", { name: /Display name/ }).fill("Nadia Contributor");
  await dialog.getByRole("combobox", { name: /Role/ }).click();
  await page.getByRole("option", { name: "Operator" }).click();

  await expect(dialog.getByRole("checkbox", { name: /Administrator/ })).not.toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: /Compliance manager/ })).not.toBeChecked();

  await dialog.getByRole("button", { name: "Add member" }).click();
  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Nadia Contributor" });
  await expect(codeDialog).toBeVisible();

  expect(writes).toHaveLength(1);
  const body = writes[0]!.body as Add;
  expect(body.role).toBe("operator");
  expect(body.presets).toEqual(["contributor"]);
  expect(body.presets).not.toContain("administrator");
  expect(body.presets).not.toContain("compliance_manager");

  await codeDialog.getByRole("checkbox", { name: "I copied this link" }).check();
  await codeDialog.getByRole("button", { name: "Done" }).click();
  await expect(table.getByRole("row").filter({ hasText: "Nadia Contributor" }).getByText("Contributor", { exact: true })).toBeVisible();
});

test("operators change an operator's permissions from the row menu", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, omar, tester], writes);
  await page.goto("/?view=members");

  await openMenu(page, "Omar Haddad");
  await page.getByRole("menuitem", { name: "Change permissions" }).click();
  const dialog = page.getByRole("dialog", { name: "Change permissions for Omar Haddad" });
  await expect(dialog.getByRole("checkbox", { name: /Control owner/ })).toBeChecked();
  await dialog.getByRole("button", { name: "Change permissions" }).click();
  expect(writes).toHaveLength(0);
  await dialog.getByRole("checkbox", { name: /Contributor/ }).check();
  await dialog.getByRole("checkbox", { name: /Approver/ }).check();
  await dialog.getByRole("button", { name: "Change permissions" }).click();
  await expect(dialog).toBeHidden();
  expect(writes.at(-1)).toEqual({ path: "/api/members/omar/role", body: {
    workspaceId: operator.workspaceId, memberId: operator.memberId, role: "operator",
    presets: ["control_owner", "contributor", "approver"], requestId,
  } });
  await expect(page.getByRole("button", { name: "Actions for Omar Haddad" })).toBeFocused();
  await expect(memberList(page)
    .getByRole("row").filter({ hasText: "Omar Haddad" })
    .getByText("Control owner, Contributor, Approver", { exact: true })).toBeVisible();

  // An external member holds no presets.
  await openMenu(page, "Tess Tester");
  await expect(page.getByRole("menuitem", { name: "Change role" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Change permissions" })).toHaveCount(0);
});

test("operators change a role in place and focus returns to the row menu", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, tester], writes);
  await page.goto("/?view=members");

  await openMenu(page, "Tess Tester");
  await page.getByRole("menuitem", { name: "Change role" }).click();
  const roleDialog = page.getByRole("dialog", { name: "Change role for Tess Tester" });
  await roleDialog.getByRole("button", { name: "Change role" }).click();
  await expect(roleDialog.getByRole("combobox", { name: /New role/ })).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  await roleDialog.getByRole("combobox", { name: /New role/ }).click();
  await expect(page.getByRole("option", { name: /Tester/ })).toHaveAttribute("aria-disabled", "true");
  await page.getByRole("option", { name: "Operator" }).click();
  await roleDialog.getByRole("button", { name: "Change role" }).click();
  await expect(roleDialog).toBeHidden();
  expect(writes.at(-1)).toEqual({ path: "/api/members/tess/role", body: {
    workspaceId: operator.workspaceId, memberId: operator.memberId, role: "operator", requestId,
  } });
  const table = memberList(page);
  await expect(table.getByRole("row").filter({ hasText: "Tess Tester" }).getByText("Operator", { exact: true })).toHaveCount(
    page.viewportSize()!.width < 768 ? 0 : 1,
  );
  await expect(page.getByRole("button", { name: "Actions for Tess Tester" })).toBeFocused();

  await openMenu(page, "Olivia Operator");
  await expect(page.getByRole("menuitem", { name: "Deactivate" })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Change role" }).click();
  const selfDialog = page.getByRole("dialog", { name: "Change role for Olivia Operator" });
  await selfDialog.getByRole("combobox", { name: /New role/ }).click();
  await page.getByRole("option", { name: "Tester" }).click();
  await selfDialog.getByRole("button", { name: "Change role" }).click();
  await expect(selfDialog.getByRole("alert")).toBeVisible();
  await expect(selfDialog).toBeVisible();
  expect(writes.at(-1)?.path).toBe("/api/members/owner/role");
});

test("a member who has never signed in reads Invited until the link expires, then Invitation expired", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  const invited: Row = { ...tester, codeExpiresAt: "2099-01-01T00:00:00Z" };
  await mockDirectory(page, [owner, invited, omar]);
  await page.goto("/?view=members");

  const status = (name: string) => page.getByRole("row").filter({ hasText: name }).or(page.getByRole("listitem").filter({ hasText: name }))
    .locator("[data-status-form]").first();
  await expect(status("Olivia Operator")).toHaveText(/^Active/);
  await expect(status("Tess Tester")).toHaveText(/^Invited/);
  await expect(status("Omar Haddad")).toHaveText(/^Invitation expired/);
  await expect(page.getByText("Not signed in yet")).toHaveCount(0);
  // The expired invitation offers a new link.
  await openMenu(page, "Omar Haddad");
  await expect(page.getByRole("menuitem", { name: "Resend invitation" })).toBeVisible();
});

test("operators reissue a sign-in code that is shown once", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, tester], writes);
  await page.goto("/?view=members");

  await openMenu(page, "Tess Tester");
  await page.getByRole("menuitem", { name: "Resend invitation" }).click();
  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Tess Tester" });
  await expect(codeDialog.getByText(code)).toBeVisible();
  await expect(codeDialog.getByRole("button", { name: "Copy link" })).toBeFocused();
  expect(writes.at(-1)).toEqual({ path: "/api/members/tess/access-code", body: {
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId,
  } });
  await page.keyboard.press("Escape");
  await expect(codeDialog).toBeVisible();
  await codeDialog.getByRole("checkbox", { name: "I copied this link" }).check();
  await codeDialog.getByRole("button", { name: "Done" }).click();
  await expect(codeDialog).toBeHidden();
  await expect(page.getByText(code)).toHaveCount(0);
  expect(page.url()).not.toContain(code);
  await expect(page.getByRole("button", { name: "Actions for Tess Tester" })).toBeFocused();
});

test("an invitation link goes out by email when the server can send it, and Done then needs no copy", async ({ page }) => {
  await mockSession(page);
  const tessWithEmail: Row = { ...tester, contactEmail: "tess@example.test" };
  await mockDirectory(page, [owner, tessWithEmail], []);
  const sent: unknown[] = [];
  let reply = 502;
  await page.route("**/api/invitations/email", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { available: true } });
    sent.push(route.request().postDataJSON());
    return reply === 204
      ? route.fulfill({ status: 204 })
      : route.fulfill({ status: reply, json: { error: "invitation_email_failed" } });
  });
  await page.goto("/?view=members");

  await openMenu(page, "Tess Tester");
  await page.getByRole("menuitem", { name: "Resend invitation" }).click();
  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Tess Tester" });
  const email = codeDialog.getByRole("button", { name: "Email it to tess@example.test" });
  await email.click();
  await expect.poll(() => sent.length).toBe(1);
  await expect(email).toBeEnabled();
  await expect(codeDialog.getByText(code)).toBeVisible();
  await expect(codeDialog.getByRole("button", { name: "Done" })).toBeDisabled();

  reply = 204;
  await email.click();
  await expect(email).toHaveCount(0);
  await expect(codeDialog.getByRole("button", { name: "Copy link" })).toBeFocused();
  expect(sent).toEqual([{ code }, { code }]);
  await codeDialog.getByRole("button", { name: "Done" }).click();
  await expect(codeDialog).toBeHidden();
});

test("without server email the invitation link offers no email action", async ({ page }) => {
  await mockSession(page);
  await mockDirectory(page, [owner, { ...tester, contactEmail: "tess@example.test" }], []);
  let asked = 0;
  await page.route("**/api/invitations/email", (route) => {
    asked += 1;
    return route.fulfill({ json: { available: false } });
  });
  await page.goto("/?view=members");

  await openMenu(page, "Tess Tester");
  await page.getByRole("menuitem", { name: "Resend invitation" }).click();
  await expect.poll(() => asked).toBe(1);
  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Tess Tester" });
  await expect(codeDialog.getByText(code)).toBeVisible();
  await expect(codeDialog.getByRole("button", { name: /Email it to/ })).toHaveCount(0);
});

test("a member with no display name reads Name not set, with the ID as plain text, in the table, the menu and both dialogs", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  const nameless: Row = { ...tester, memberId: "svc-9f3a2c71", displayName: null, role: "reviewer" };
  const other: Row = { ...tester, memberId: "svc-4b8e1d05", displayName: null, role: "participant" };
  const emailOnly: Row = {
    ...tester, memberId: "email-only", displayName: "email-only@example.invalid",
    contactEmail: "EMAIL-ONLY@example.invalid", role: "operator",
  };
  await mockDirectory(page, [owner, nameless, other, emailOnly], writes);
  await page.goto("/?view=members");
  const table = memberList(page);
  const row = table.getByRole("row").filter({ hasText: nameless.memberId });
  await expect(row.getByText("Name not set", { exact: true })).toBeVisible();
  // Email-fallback members show the address once instead of repeating it on the supporting line.
  const emailRow = table.getByRole("row").filter({ hasText: "email-only@example.invalid" });
  await expect(emailRow).toBeVisible();
  expect((await emailRow.innerText()).match(/email-only@example\.invalid/gi)).toHaveLength(1);
  // Two members with no name are told apart by their IDs, plain text and not a chip with a copy control.
  await expect(table.getByText(other.memberId, { exact: true })).toBeVisible();
  await expect(row.getByText(nameless.memberId, { exact: true })).toBeVisible();
  await expect(table.getByRole("button", { name: /^Copy/ })).toHaveCount(0);
  await expect(table.locator("code")).toHaveCount(0);

  await openMenu(page, `Name not set (${nameless.memberId})`);
  await page.getByRole("menuitem", { name: "Change role" }).click();
  const roleDialog = page.getByRole("dialog", { name: "Change role for Name not set" });
  await expect(roleDialog).toContainText(nameless.memberId);
  await expect(roleDialog).toContainText("This member is signed out and signs in again");
  await expect(roleDialog.locator("code")).toHaveCount(0);
  await roleDialog.getByRole("button", { name: "Cancel" }).click();

  await openMenu(page, `Name not set (${nameless.memberId})`);
  await page.getByRole("menuitem", { name: "Resend invitation" }).click();
  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Name not set" });
  await expect(codeDialog).toContainText(nameless.memberId);
  await expect(codeDialog).toContainText("Send it to this member through a private channel");
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]));
  expect(scan.violations).toEqual([]);
});

test("deactivation confirms with focus on Cancel and stays open after a failure", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  const quinn: Row = { ...tester, memberId: "quinn", displayName: "Quinn Participant", role: "participant", lastSignedInAt: "2026-12-02T09:15:00Z" };
  await mockDirectory(page, [owner, quinn, tester], writes, { deactivate: 1 });
  await page.goto("/?view=members");
  const deactivations = () => writes.filter((write) => write.path.endsWith("/deactivate"));

  await openMenu(page, "Quinn Participant");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Deactivate Quinn Participant?" });
  await expect(confirm.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(confirm).toBeHidden();
  expect(deactivations()).toHaveLength(0);
  await expect(page.getByRole("button", { name: "Actions for Quinn Participant" })).toBeFocused();

  await openMenu(page, "Quinn Participant");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  await confirm.getByRole("button", { name: "Deactivate member" }).click();
  await expect(confirm.getByRole("button", { name: "Retry deactivation" })).toBeVisible();
  await expect(confirm).toBeVisible();
  expect(deactivations()).toHaveLength(1);

  await confirm.getByRole("button", { name: "Retry deactivation" }).click();
  await expect(confirm).toBeHidden();
  expect(deactivations()).toHaveLength(2);
  const [first, retry] = deactivations().map((write) => (write.body as { requestId: string }).requestId);
  expect(retry).toBe(first);
  await expect(page.getByRole("button", { name: "Actions for Quinn Participant" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Actions for Tess Tester" })).toBeFocused();
  const row = memberList(page).getByRole("row").filter({ hasText: "Quinn Participant" });
  await showDeactivated(page);
  await expect(row.getByText("Ended")).toBeVisible();
  await expect(row.locator('time[datetime="2026-12-03T10:00:00Z"]')).toHaveText("3 Dec 2026, 10:00 UTC");
});

test("a member another operator already changed reloads the list and says so in an error toast with no Retry", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  const quinn: Row = { ...tester, memberId: "quinn", displayName: "Quinn Participant", role: "participant", lastSignedInAt: "2026-12-02T09:15:00Z" };
  await mockDirectory(page, [owner, quinn, tester], writes, { vanished: "quinn" });
  let reads = 0;
  page.on("request", (request) => {
    if (request.method() === "GET" && membersPath.test(request.url())) reads += 1;
  });
  await page.goto("/?view=members");
  const table = memberList(page);
  await expect(table.first()).toBeVisible();
  const readsBefore = reads;

  await openMenu(page, "Quinn Participant");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Deactivate Quinn Participant?" });
  await confirm.getByRole("button", { name: "Deactivate member" }).click();

  await expect(page.getByLabel("Notifications").getByText("This member was changed by another operator")).toBeVisible();
  await expect(confirm).toBeHidden();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  await expect(table.first()).toBeVisible();
  await showDeactivated(page);
  await expect(table.getByRole("row").filter({ hasText: "Quinn Participant" }).getByText("Ended")).toBeVisible();
  await expect(table.getByText("Tess Tester")).toBeVisible();
  expect(reads).toBe(readsBefore + 1);
  // The toast comes from the app's one viewport, not Astryx's fallback.
  await expect(page.locator("[data-astryx-toast-fallback]")).toHaveCount(0);

  // The member is gone, so the same request can only fail again.
  await expect(notifications(page).getByRole("button", { name: "Retry" })).toHaveCount(0);
});

test("a member list that cannot be found keeps the Members view unavailable", async ({ page }) => {
  await mockSession(page);
  await page.route(membersPath, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/?view=members");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add member", exact: true })).toHaveCount(0);
  await expect(memberList(page)).toHaveCount(0);
});

test("the member list shows who needs an action first, then active members, and folds the deactivated ones", async ({ page }) => {
  await mockSession(page);
  await mockDirectory(page, [former, owner, tester]);
  await page.goto("/?view=members");
  const tables = memberList(page);
  await expect(tables).toHaveCount(2);
  await expect(tables.nth(0)).toHaveAccessibleName("Needs action");
  await expect(tables.nth(0).getByText("Tess Tester")).toBeVisible();
  await expect(tables.nth(1)).toHaveAccessibleName("Active");
  await expect(tables.nth(1).getByRole("link", { name: "Olivia Operator", exact: true })).toBeVisible();
  await expect(tables.getByText("Rex Reviewer")).toHaveCount(0);

  const fold = deactivatedFold(page);
  await expect(fold).toHaveAccessibleName("Deactivated 1");
  await expect(fold).toHaveAttribute("aria-expanded", "false");
  await fold.click();
  await expect(tables).toHaveCount(3);
  await expect(tables.nth(2)).toHaveAccessibleName("Deactivated");
  await expect(tables.nth(2).getByText("Rex Reviewer")).toBeVisible();
});

test("a group that goes on past the page counts every member the server holds in it", async ({ page }) => {
  await mockSession(page);
  await page.route(membersPath, (route) => route.fulfill({
    json: memberDirectory(operator, [tester, owner], { nextAfter: "1:owner", totals: { needsAction: 25, active: 40, deactivated: 3 } }),
  }));
  await page.goto("/?view=members");
  await expect(page.getByRole("button", { name: "Needs action 25" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Active 40" })).toBeVisible();
  await expect(deactivatedFold(page)).toHaveCount(0);
});

test("the member list fits narrow screens with a 44 px action target", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await mockDirectory(page, [owner, tester, former]);
  await page.goto("/?view=members");
  const menu = page.getByRole("button", { name: "Actions for Tess Tester" });
  await expect(menu).toBeVisible();
  const box = (await menu.boundingBox())!;
  if (page.viewportSize()!.width < 640) {
    expect(Math.min(box.width, box.height)).toBeGreaterThanOrEqual(44);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  if (page.viewportSize()!.width < 768) {
    await expect(memberList(page).first().getByRole("columnheader")).toHaveCount(2);
  }
});

test("example roster members cannot be modified and omit the Actions column when no mutable rows exist", async ({ page }) => {
  await mockSession(page);
  const priya: Row = { ...owner, memberId: "example-operator", displayName: "Priya Shah", contactEmail: null, exampleRoster: true };
  const daniel: Row = { ...tester, memberId: "example-reviewer", displayName: "Daniel Okafor", role: "reviewer", exampleRoster: true };

  // Mixed roster: Actions column stays for mutable rows while example rows expose no row actions.
  await mockDirectory(page, [priya, daniel, tester]);
  await page.goto("/?view=members");
  await expect(page.getByRole("columnheader", { name: "Actions", exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Actions for Tess Tester" })).toBeVisible();
  for (const member of [priya, daniel]) {
    await expect(page.getByRole("button", { name: `Actions for ${member.displayName}` })).toHaveCount(0);
  }

  // Pure example roster: Actions column is omitted completely.
  await mockDirectory(page, [priya, daniel]);
  await page.goto("/?view=members");
  await expect(memberList(page).getByRole("row")).toHaveCount(3);
  await expect(page.getByRole("columnheader", { name: "Actions", exact: true })).toHaveCount(0);
  for (const member of [priya, daniel]) {
    await expect(page.getByRole("button", { name: `Actions for ${member.displayName}` })).toHaveCount(0);
  }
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
    await expect(memberList(page)).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Members", exact: true })).toHaveCount(0);
    expect(requested).toBe(false);
  });
}

for (const presets of [["auditor_admin"], "administrator"]) {
  test(`a member row with presets the matrix does not know (${JSON.stringify(presets)}) keeps the screen and offers Retry`, async ({ page }) => {
    let rows: unknown[] = [listedMember(owner), { ...listedMember(omar), presets }];
    await mockSession(page);
    await page.route(membersPath, (route) =>
      route.fulfill({ json: {
        access: operator, signInMethod: "accessCode", members: rows, totals: { needsAction: 1, active: 1, deactivated: 0 }, nextAfter: null,
      } }));
    await page.goto("/?view=members");
    await expect(page.getByRole("heading", { name: "Members", exact: true, level: 1 })).toBeVisible();
    const retry = page.getByRole("button", { name: "Retry", exact: true });
    await expect(retry).toBeVisible();
    await expect(memberList(page)).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Could not load this view" }), "the view itself failed to render").toHaveCount(0);

    rows = [listedMember(owner), listedMember(omar)];
    await retry.click();
    await expect(memberList(page).getByText(omar.displayName!)).toBeVisible();
  });
}

test("members page forward and back with Pagination instead of Load more", async ({ page }) => {
  await mockSession(page);
  const reads: string[] = [];
  const allMembers = [omar, owner, tester];
  await page.route(membersPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const url = new URL(route.request().url());
    reads.push(url.search);
    const after = url.searchParams.get("after");
    const search = url.searchParams.get("search")?.trim().toLowerCase() ?? "";
    if (search) {
      const matched = allMembers
        .filter((row) =>
          (row.displayName?.toLowerCase().includes(search) ?? false)
          || (row.contactEmail?.toLowerCase().includes(search) ?? false))
        .filter((row) => !after || row.memberId > after);
      return route.fulfill({ json: memberDirectory(operator, matched) });
    }
    return route.fulfill({ json: memberDirectory(operator, after === "1:owner" ? [tester] : [omar, owner], {
      nextAfter: after === "1:owner" ? null : "1:owner",
    }) });
  });
  await page.goto("/members");
  const table = memberList(page);
  const pages = page.getByRole("navigation", { name: "Member pages" });
  await expect(table.getByRole("link", { name: "Olivia Operator", exact: true })).toBeVisible();
  await expect(table.getByText("Omar Haddad")).toBeVisible();
  await expect(table.getByText("Tess Tester")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Load more/i })).toHaveCount(0);
  await expect(pages.getByRole("button", { name: "Previous page" })).toBeDisabled();
  await expect(pages.getByRole("button", { name: "Next page" })).toBeEnabled();

  await pages.getByRole("button", { name: "Next page" }).click();
  await expect(table.getByText("Tess Tester")).toBeVisible();
  await expect(table.getByText("Omar Haddad")).toHaveCount(0);
  expect(reads).toEqual(["", "?after=1%3Aowner"]);
  await expect(pages.getByRole("button", { name: "Next page" })).toBeDisabled();
  await expect(pages.getByRole("button", { name: "Previous page" })).toBeEnabled();

  await pages.getByRole("button", { name: "Previous page" }).click();
  await expect(table.getByText("Omar Haddad")).toBeVisible();
  await expect(table.getByText("Tess Tester")).toHaveCount(0);
  await expect(pages.getByRole("button", { name: "Previous page" })).toBeDisabled();
  await expect(pages.getByRole("button", { name: "Next page" })).toBeEnabled();

  // Searching from page 1 queries the server, updates ?q= with replace history, survives reload,
  // and finds a member beyond page 1.
  const search = page.getByRole("searchbox", { name: "Search members" });
  await expect(search).toHaveAttribute("maxlength", String(EMAIL_MAX));
  const historyBeforeSearch = await page.evaluate(() => window.history.length);
  await search.fill("Tess");
  await expect(page).toHaveURL(/\/settings\/members\?q=Tess$/);
  await expect(table.getByText("Tess Tester")).toBeVisible();
  await expect(table.getByText("Omar Haddad")).toHaveCount(0);
  expect(reads.at(-1)).toBe("?search=Tess");
  expect(await page.evaluate(() => window.history.length)).toBe(historyBeforeSearch);

  await page.reload();
  await expect(page).toHaveURL(/\/settings\/members\?q=Tess$/);
  await expect(search).toHaveValue("Tess");
  await expect(table.getByText("Tess Tester")).toBeVisible();
  await expect(table.getByText("Omar Haddad")).toHaveCount(0);
  expect(reads.at(-1)).toBe("?search=Tess");

  // Starting a search from page 2 resets to page 1 (no stale `after` cursor) and zero matches can be cleared.
  await search.fill("");
  await expect(page).toHaveURL(/\/settings\/members$/);
  await expect(table.getByText("Omar Haddad")).toBeVisible();
  await pages.getByRole("button", { name: "Next page" }).click();
  await expect(table.getByText("Tess Tester")).toBeVisible();
  await search.fill("Omar");
  await expect(page).toHaveURL(/\/settings\/members\?q=Omar$/);
  await expect(table.getByText("Omar Haddad")).toBeVisible();
  await expect(table.getByText("Tess Tester")).toHaveCount(0);
  expect(reads.at(-1)).toBe("?search=Omar");

  await search.fill("nobody");
  await expect(page).toHaveURL(/\/settings\/members\?q=nobody$/);
  await expect(table).toHaveCount(0);
  await page.getByRole("button", { name: "Clear search", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/members$/);
  await expect(search).toHaveValue("");
  await expect(table.getByText("Omar Haddad")).toBeVisible();

  // Deep links carrying a NUL byte or an over-limit `q` are sanitized and clamped to EMAIL_MAX.
  const clamped = `a${"b".repeat(EMAIL_MAX - 1)}`;
  await page.goto(`/settings/members?q=${encodeURIComponent(`a\0${"b".repeat(EMAIL_MAX + 10)}`)}`);
  await expect(search).toHaveValue(clamped);
  await expect.poll(() => reads.at(-1)).toBe(`?search=${clamped}`);
});

test("a failed members page keeps the rows already shown, offers Retry, and recovers on Retry", async ({ page }) => {
  await mockSession(page);
  const reads: string[] = [];
  let page2Failures = 1;
  await page.route(membersPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const url = new URL(route.request().url());
    reads.push(url.search);
    const after = url.searchParams.get("after");
    if (after === "1:owner") {
      if (page2Failures > 0) {
        page2Failures -= 1;
        return route.fulfill({ status: 500, json: { error: "failed" } });
      }
      return route.fulfill({ json: memberDirectory(operator, [tester]) });
    }
    return route.fulfill({ json: memberDirectory(operator, [omar, owner], { nextAfter: "1:owner" }) });
  });
  await page.goto("/members");
  const table = memberList(page);
  const pages = page.getByRole("navigation", { name: "Member pages" });
  await expect(table.getByText("Omar Haddad")).toBeVisible();

  await pages.getByRole("button", { name: "Next page" }).click();
  const main = page.getByRole("main");
  const failure = main.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
  const retry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(failure).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(table.getByText("Omar Haddad")).toBeVisible();
  await expect(table.getByText("Tess Tester")).toHaveCount(0);
  await expect(pages.getByRole("button", { name: "Previous page" })).toBeEnabled();
  await expect(pages.getByRole("button", { name: "Next page" })).toBeDisabled();

  await retry.click();
  await expect(table.getByText("Tess Tester")).toBeVisible();
  await expect(table.getByText("Omar Haddad")).toHaveCount(0);
  await expect(failure).toHaveCount(0);
  await expect(retry).toHaveCount(0);
  expect(reads).toEqual(["", "?after=1%3Aowner", "?after=1%3Aowner"]);
});

test("returning to the previous page after a failed members page clears the error banner", async ({ page }) => {
  await mockSession(page);
  await page.route(membersPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "1:owner") return route.fulfill({ status: 500, json: { error: "failed" } });
    return route.fulfill({ json: memberDirectory(operator, [omar, owner], { nextAfter: "1:owner" }) });
  });
  await page.goto("/members");
  const table = memberList(page);
  const pages = page.getByRole("navigation", { name: "Member pages" });
  await expect(table.getByText("Omar Haddad")).toBeVisible();

  await pages.getByRole("button", { name: "Next page" }).click();
  const main = page.getByRole("main");
  const failure = main.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
  const retry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(failure).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(table.getByText("Omar Haddad")).toBeVisible();

  await pages.getByRole("button", { name: "Previous page" }).click();
  await expect(failure).toHaveCount(0);
  await expect(retry).toHaveCount(0);
  await expect(table.getByText("Omar Haddad")).toBeVisible();
  await expect(pages.getByRole("button", { name: "Next page" })).toBeEnabled();
});

test("an empty later members page keeps Pagination so the previous page stays in reach", async ({ page }) => {
  await mockSession(page);
  await page.route(membersPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const after = new URL(route.request().url()).searchParams.get("after");
    return route.fulfill({ json: memberDirectory(operator, after === "1:owner" ? [] : [omar, owner], {
      nextAfter: after === "1:owner" ? null : "1:owner",
    }) });
  });
  await page.goto("/members");
  const table = memberList(page);
  const pages = page.getByRole("navigation", { name: "Member pages" });
  await expect(table.getByText("Omar Haddad")).toBeVisible();

  await pages.getByRole("button", { name: "Next page" }).click();
  await expect(table).toHaveCount(0);
  await expect(pages.getByRole("button", { name: "Previous page" })).toBeEnabled();
  await pages.getByRole("button", { name: "Previous page" }).click();
  await expect(table.getByText("Omar Haddad")).toBeVisible();
});

const outOfScopeMemberReplies: ReadonlyArray<{
  kind: string;
  reply: { status?: number; contentType?: string; body?: string; json?: unknown };
}> = [
  {
    kind: "mismatched workspace access",
    reply: {
      json: memberDirectory({ ...operator, workspaceId: "other-workspace" }, [owner, tester]),
    },
  },
  {
    kind: "an unreadable non-JSON body",
    reply: { status: 200, contentType: "text/html", body: "<html><body>proxy error</body></html>" },
  },
];

for (const { kind, reply } of outOfScopeMemberReplies) {
  test(`a member directory reply with ${kind} settles in the unavailable state without looping session checks`, async ({ page }) => {
    await page.clock.install();
    let sessionReads = 0;
    let memberReads = 0;
    let replyValid = false;
    await page.route("**/api/session", (route) => {
      sessionReads += 1;
      return route.fulfill({ json: operator });
    });
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route(membersPath, (route) => {
      if (route.request().method() !== "GET") return route.fallback();
      memberReads += 1;
      if (replyValid) {
        return route.fulfill({ json: memberDirectory(operator, [owner, tester]) });
      }
      return route.fulfill(reply);
    });

    await page.goto("/members");
    const unavailable = page.getByRole("heading", { name: "View unavailable", exact: true });
    const recheck = page.getByRole("button", { name: "Recheck access", exact: true });
    await expect(unavailable).toBeVisible();
    await expect(recheck).toBeVisible();
    await expect(page.getByRole("button", { name: "Add member", exact: true })).toHaveCount(0);
    await expect(memberList(page)).toHaveCount(0);

    await page.clock.fastForward(300);
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    expect(sessionReads).toBe(1);
    expect(memberReads).toBe(1);
    await expect(unavailable).toBeVisible();

    replyValid = true;
    await recheck.click();
    await expect(memberList(page).getByText("Tess Tester")).toBeVisible();
    expect(sessionReads).toBe(2);
    expect(memberReads).toBe(2);
  });
}

test("adding or deactivating a member reads the list again from page 1, so no member is skipped or shown twice", async ({ page }) => {
  await mockSession(page);
  const active = (memberId: string, displayName: string): Row => ({ ...owner, memberId, displayName, presets: [] });
  let allMembers: Row[] = [owner, active("ben", "Ben Active"), active("cara", "Cara Active"), active("dan", "Dan Active")];
  const reads: string[] = [];
  // The server's order: who needs an action, then the active, then the deactivated, each by member ID, two to a page.
  const position = (cursor: string) => {
    const [rank = "", memberId = ""] = cursor.split(":");
    return { rank: Number(rank), memberId };
  };
  const isAfter = (cursor: string, after: string) => {
    const [left, right] = [position(cursor), position(after)];
    return left.rank > right.rank || (left.rank === right.rank && left.memberId > right.memberId);
  };
  const ordered = () => allMembers.map((row) => ({ row, cursor: memberCursor(row) }))
    .sort((left, right) => (isAfter(left.cursor, right.cursor) ? 1 : -1));
  await mockDirectory(page, []);
  await page.route(membersPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Add = route.request().postDataJSON();
      const created: Row = {
        ...tester, memberId: mockGeneratedId(body), displayName: body.displayName, contactEmail: body.contactEmail ?? null,
        role: body.role, presets: body.presets ?? [], codeExpiresAt: "2026-12-03T10:15:00Z",
      };
      allMembers = [...allMembers, created];
      return route.fulfill({
        json: { access: operator, member: listedMember(created), accessCode: { code, expiresAt: "2026-12-03T10:15:00Z" } },
      });
    }
    const after = new URL(route.request().url()).searchParams.get("after");
    reads.push(after ?? "");
    const rest = ordered().filter(({ cursor }) => after === null || isAfter(cursor, after));
    const shown = rest.slice(0, 2);
    return route.fulfill({ json: memberDirectory(operator, shown.map(({ row }) => row), {
      nextAfter: rest.length > 2 ? shown.at(-1)!.cursor : null,
      totals: {
        needsAction: allMembers.filter((row) => listedMember(row).standing === "needsAction").length,
        active: allMembers.filter((row) => listedMember(row).standing === "active").length,
        deactivated: allMembers.filter((row) => listedMember(row).standing === "deactivated").length,
      },
    }) });
  });
  await page.route(/\/api\/members\/[a-z0-9_-]+\/deactivate$/, (route) => {
    const memberId = new URL(route.request().url()).pathname.split("/")[3];
    const member = { ...allMembers.find((row) => row.memberId === memberId)!, role: null, presets: [], deactivatedAt: "2026-12-03T10:00:00Z" };
    allMembers = allMembers.map((row) => (row.memberId === memberId ? member : row));
    return route.fulfill({ json: { access: operator, member: listedMember(member), accessCode: null } });
  });

  await page.goto("/members");
  const table = memberList(page);
  const pages = page.getByRole("navigation", { name: "Member pages" });
  await expect(table.getByText("Ben Active")).toBeVisible();
  await expect(table.getByText("Cara Active")).toBeVisible();

  // Cara ends page 1. Deactivated, she moves to the last group; Next still reaches Dan and Olivia.
  await openMenu(page, "Cara Active");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  await page.getByRole("alertdialog", { name: "Deactivate Cara Active?" }).getByRole("button", { name: "Deactivate member" }).click();
  await expect(table.getByText("Cara Active")).toHaveCount(0);
  await expect(table.getByText("Dan Active")).toBeVisible();
  await pages.getByRole("button", { name: "Next page" }).click();
  await expect(table.getByRole("link", { name: "Olivia Operator", exact: true })).toBeVisible();
  await showDeactivated(page);
  await expect(table.getByText("Cara Active")).toHaveCount(1);
  expect(reads.at(-1)).toBe("1:dan");

  // A new member needs an action, so the list starts again at page 1, where the server lists them, and shows them once.
  await page.getByRole("button", { name: "Add member", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add member" });
  await dialog.getByRole("textbox", { name: /Display name/ }).fill("Zoe Zimmerman");
  await dialog.getByRole("combobox", { name: /Role/ }).click();
  await page.getByRole("option", { name: "Participant" }).click();
  await dialog.getByRole("button", { name: "Add member" }).click();
  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Zoe Zimmerman" });
  await codeDialog.getByRole("checkbox", { name: "I copied this link" }).check();
  await codeDialog.getByRole("button", { name: "Done" }).click();
  await expect(codeDialog).toBeHidden();
  await expect(table.getByText("Zoe Zimmerman")).toHaveCount(1);
  await expect(pages.getByRole("button", { name: "Previous page" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Needs action 1" })).toBeVisible();
  await pages.getByRole("button", { name: "Next page" }).click();
  await expect(table.getByText("Dan Active")).toBeVisible();
  await expect(table.getByText("Zoe Zimmerman")).toHaveCount(0);
});

test("a failed sign-in code reissue reports its failure in a toast while a page-load error banner is active", async ({ page }) => {
  await mockSession(page);
  await page.route(membersPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "1:owner") return route.fulfill({ status: 500, json: { error: "failed" } });
    return route.fulfill({
      json: memberDirectory(operator, [omar, owner], { nextAfter: "1:owner" }),
    });
  });

  let outcome: "409" | "500" | "200" = "409";
  const reissueRequestIds: string[] = [];
  await page.route(/\/api\/members\/omar\/access-code$/, (route) => {
    const body = route.request().postDataJSON() as { requestId: string };
    reissueRequestIds.push(body.requestId);
    if (outcome === "409") return route.fulfill({ status: 409, json: { error: "sign_in_method_unavailable" } });
    if (outcome === "500") return route.fulfill({ status: 500, json: { error: "internal_error" } });
    return route.fulfill({
      json: { access: operator, member: listedMember(omar), accessCode: { code, expiresAt: "2026-12-03T10:15:00Z" } },
    });
  });

  await page.goto("/members");
  const table = memberList(page);
  const pages = page.getByRole("navigation", { name: "Member pages" });
  await expect(table.getByText("Omar Haddad")).toBeVisible();

  await pages.getByRole("button", { name: "Next page" }).click();
  const main = page.getByRole("main");
  const pageError = main.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
  await expect(pageError).toBeVisible();
  await expect(table.getByText("Omar Haddad")).toBeVisible();

  // 409 refusal while vm.status === "error" surfaces an error toast without stacking a second banner.
  await openMenu(page, "Omar Haddad");
  await page.getByRole("menuitem", { name: "Resend invitation" }).click();
  const toastRegion = notifications(page);
  await expect(toastRegion.getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
  await expect(toastRegion).toContainText(/sign-in links are not used/i);
  await expect(toastRegion.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.locator("[data-astryx-toast-fallback]")).toHaveCount(0);
  await expect(main.getByRole("alert")).toHaveCount(1);
  await expect(pageError).toBeVisible();

  await dismissToasts(page);

  // 500 failure while vm.status === "error" surfaces an error toast with Retry that recovers with the same requestId.
  outcome = "500";
  await openMenu(page, "Omar Haddad");
  await page.getByRole("menuitem", { name: "Resend invitation" }).click();
  await expect(toastRegion.getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
  await expect(toastRegion).toContainText(/new link|try again/i);
  const retryButton = toastRegion.getByRole("button", { name: "Retry" });
  await expect(retryButton).toBeVisible();
  await expect(main.getByRole("alert")).toHaveCount(1);
  await expect(pageError).toBeVisible();

  outcome = "200";
  await retryButton.click();
  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Omar Haddad" });
  await expect(codeDialog).toBeVisible();
  await expect(codeDialog.getByText(code)).toBeVisible();
  expect(reissueRequestIds).toHaveLength(3);
  expect(reissueRequestIds[2]).toBe(reissueRequestIds[1]);
  await codeDialog.getByRole("checkbox", { name: "I copied this link" }).check();
  await codeDialog.getByRole("button", { name: "Done" }).click();
  await expect(codeDialog).toBeHidden();
});

const lena: Row = { ...omar, memberId: "lena", displayName: "Lena Leaver", presets: ["control_owner", "contributor"], lastSignedInAt: "2026-12-02T09:15:00Z" };
const lenasWork = (): OwnedGroup[] => [
  { kind: "control", total: 2, memberMayOwn: true, nextAfter: null, items: [
    { id: "11", title: "Access reviews", detail: null },
    { id: "12", title: "Backups", detail: null },
  ] },
  { kind: "evidence_request", total: 1, memberMayOwn: true, nextAfter: null, items: [
    { id: "21", parentId: "11", title: "Quarterly access list", detail: "Export of every account with admin rights" },
  ] },
];

/** The members who may take over each kind of work, as the members route lists them; `reads` collects each request. */
async function mockHandoverOwners(page: Page, reads: string[] = []) {
  await page.route(/\/api\/members\/[a-z0-9_-]+\/handover-owners\?/, (route) => {
    const url = new URL(route.request().url());
    reads.push(`${url.pathname}${url.search}`);
    return route.fulfill({ json: memberPage(operator, [["lena", "Lena Leaver"], ["omar", "Omar Haddad"], ["tess", "Tess Tester"]]) });
  });
}

test("deactivating a member who owns work hands it over first and leaves the rest only by choice", async ({ page }) => {
  await mockSession(page);
  await mockHandoverOwners(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, omar, lena], writes, {}, { lena: lenasWork() });
  await page.goto("/?view=members");

  await openMenu(page, "Lena Leaver");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  const drawer = page.getByRole("dialog", { name: "Hand over Lena Leaver's work" });
  await drawer.getByRole("button", { name: "2 controls" }).click();
  await expect(drawer.getByRole("list", { name: "Controls" }).getByText("Access reviews")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "1 evidence request" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Deactivate member" })).toBeDisabled();

  await drawer.getByRole("combobox", { name: /New control owner/ }).click();
  await expect(page.getByRole("option", { name: /Lena Leaver/ })).toHaveAttribute("aria-disabled", "true");
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await expect(drawer.getByRole("button", { name: "Hand over and deactivate" })).toBeDisabled();
  await drawer.getByRole("checkbox", { name: "Leave 1 item without an active owner" }).check();
  await drawer.getByRole("button", { name: "Hand over and deactivate" }).click();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("textbox", { name: /Reason/ }).fill("Leaving the company");
  await drawer.getByRole("button", { name: "Hand over and deactivate" }).click();

  await expect(drawer).toBeHidden();
  expect(writes.map((write) => write.path)).toEqual(["/api/members/lena/handover"]);
  expect(writes[0]?.body).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId, reason: "Leaving the company",
    assignments: [{ kind: "control", ownerMemberId: "omar" }], memberChange: { action: "deactivate" },
  });
  const row = memberList(page).getByRole("row").filter({ hasText: "Lena Leaver" });
  await showDeactivated(page);
  await expect(row.getByText("Ended")).toBeVisible();
});

test("a role change that would leave work its owner can no longer hold asks for new owners first", async ({ page }) => {
  await mockSession(page);
  await mockHandoverOwners(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  const reads: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/owned-work")) reads.push(new URL(request.url()).search);
  });
  await mockDirectory(page, [owner, omar, lena], writes, {}, { lena: lenasWork() });
  await page.goto("/?view=members");

  await openMenu(page, "Lena Leaver");
  await page.getByRole("menuitem", { name: "Change role" }).click();
  const roleDialog = page.getByRole("dialog", { name: "Change role for Lena Leaver" });
  await roleDialog.getByRole("combobox", { name: /New role/ }).click();
  await page.getByRole("option", { name: "Participant" }).click();
  await roleDialog.getByRole("button", { name: "Change role" }).click();

  // A participant may still answer evidence requests, so only the controls need a new owner.
  const drawer = page.getByRole("dialog", { name: "Hand over Lena Leaver's work" });
  await expect(drawer.getByRole("button", { name: "2 controls" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "1 evidence request" })).toHaveCount(0);
  expect(reads).toEqual(["?role=participant"]);
  expect(writes).toHaveLength(0);
  await drawer.getByRole("combobox", { name: /New control owner/ }).click();
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await drawer.getByRole("textbox", { name: /Reason/ }).fill("Moving to a participant role");
  await drawer.getByRole("button", { name: "Hand over and change role" }).click();

  await expect(drawer).toBeHidden();
  expect(writes.map((write) => write.path)).toEqual(["/api/members/lena/handover"]);
  expect((writes[0]?.body as { memberChange?: unknown } | undefined)?.memberChange).toEqual({ action: "change_role", role: "participant" });
});

test("an operator who holds only Administrator chooses new owners and hands the work over with the deactivation", async ({ page }) => {
  await mockSession(page, administrator);
  // The assignment picker is closed to an operator without Control owner or more, as the API answers them.
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  const ownerReads: string[] = [];
  await mockHandoverOwners(page, ownerReads);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, omar, lena], writes, {}, { lena: lenasWork() });
  await page.goto("/?view=members");

  await openMenu(page, "Lena Leaver");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  const drawer = page.getByRole("dialog", { name: "Hand over Lena Leaver's work" });
  await drawer.getByRole("combobox", { name: /New control owner/ }).click();
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await drawer.getByRole("combobox", { name: /New evidence request assignee/ }).click();
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await drawer.getByRole("textbox", { name: /Reason/ }).fill("Leaving the company");
  await drawer.getByRole("button", { name: "Hand over and deactivate" }).click();

  await expect(drawer).toBeHidden();
  expect(ownerReads).toEqual(expect.arrayContaining([
    "/api/members/lena/handover-owners?kind=control",
    "/api/members/lena/handover-owners?kind=evidence_request",
  ]));
  expect(writes).toEqual([{
    path: "/api/members/lena/handover",
    body: {
      workspaceId: operator.workspaceId, memberId: operator.memberId, requestId, reason: "Leaving the company",
      assignments: [{ kind: "control", ownerMemberId: "omar" }, { kind: "evidence_request", ownerMemberId: "omar" }],
      memberChange: { action: "deactivate" },
    },
  }]);
  const row = memberList(page).getByRole("row").filter({ hasText: "Lena Leaver" });
  await showDeactivated(page);
  await expect(row.getByText("Ended")).toBeVisible();
});

/**
 * The first save moves the controls and answers that the evidence request stayed (`skipped`), so the member's change
 * waits; `owned` then lists what the member still owns. Later saves reach the directory's own handover mock.
 */
async function holdBackFirstHandover(
  page: Page,
  writes: Array<{ path: string; body: unknown }>,
  owned: { lena: OwnedGroup[] },
  skipped: { reason: "owner_deactivated" | "not_owned"; remaining: OwnedGroup[] },
) {
  let held = true;
  await page.route(/\/api\/members\/lena\/handover$/, (route) => {
    if (!held) return route.fallback();
    held = false;
    writes.push({ path: new URL(route.request().url()).pathname, body: route.request().postDataJSON() });
    owned.lena = skipped.remaining;
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        handedOver: [{ kind: "control", id: "11", ownerMemberId: "omar" }, { kind: "control", id: "12", ownerMemberId: "omar" }],
        skipped: [{ kind: "evidence_request", id: "21", parentId: "11", ownerMemberId: "omar", reason: skipped.reason }],
        member: null,
      },
    });
  });
}

test("a handover held back by a deactivated new owner keeps the member active, says what moved and finishes with another owner", async ({ page }) => {
  await mockSession(page);
  await mockHandoverOwners(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  const owned = { lena: lenasWork() };
  await mockDirectory(page, [owner, omar, lena], writes, {}, owned);
  await holdBackFirstHandover(page, writes, owned, {
    reason: "owner_deactivated", remaining: owned.lena.filter((group) => group.kind === "evidence_request"),
  });
  await page.goto("/?view=members");

  await openMenu(page, "Lena Leaver");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  const drawer = page.getByRole("dialog", { name: "Hand over Lena Leaver's work" });
  await drawer.getByRole("combobox", { name: /New control owner/ }).click();
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await drawer.getByRole("combobox", { name: /New evidence request assignee/ }).click();
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await drawer.getByRole("textbox", { name: /Reason/ }).fill("Leaving the company");
  await drawer.getByRole("button", { name: "Hand over and deactivate" }).click();

  // The controls moved and are gone from the drawer; the member is still active; the evidence request's owner is refused.
  await expect(drawer.getByText("Lena Leaver is still active.")).toBeVisible();
  await expect(drawer.getByText(/Controls \(2\) were handed over/)).toBeVisible();
  await expect(drawer.getByRole("button", { name: "2 controls" })).toHaveCount(0);
  const evidence = drawer.getByRole("region", { name: "Evidence requests" });
  await expect(evidence.getByText("Deactivated after being chosen. Choose another owner.")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Deactivate member" })).toBeDisabled();
  const row = memberList(page).getByRole("row").filter({ hasText: "Lena Leaver" });
  await expect(row.getByText("Ended")).toHaveCount(0);

  await chosenPerson(evidence, "New evidence request assignee").click();
  await page.keyboard.type("Tess");
  await page.getByRole("option", { name: /Tess Tester/ }).click();
  await expect(evidence.getByText("Deactivated after being chosen. Choose another owner.")).toHaveCount(0);
  await expect(drawer.getByRole("textbox", { name: /Reason/ })).toHaveValue("Leaving the company");
  await drawer.getByRole("button", { name: "Hand over and deactivate" }).click();

  await expect(drawer).toBeHidden();
  expect(writes.map((write) => write.path)).toEqual(["/api/members/lena/handover", "/api/members/lena/handover"]);
  expect(writes[1]?.body).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId, reason: "Leaving the company",
    assignments: [{ kind: "evidence_request", ownerMemberId: "tess" }], memberChange: { action: "deactivate" },
  });
  await showDeactivated(page);
  await expect(row.getByText("Ended")).toBeVisible();
});

test("when a held-back handover leaves nothing to hand over, the drawer says so and its save only deactivates", async ({ page }) => {
  await mockSession(page);
  await mockHandoverOwners(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  const owned = { lena: lenasWork() };
  await mockDirectory(page, [owner, omar, lena], writes, {}, owned);
  // The evidence request was handed over by someone else meanwhile, so the work this member owns is now empty.
  await holdBackFirstHandover(page, writes, owned, { reason: "not_owned", remaining: [] });
  await page.goto("/?view=members");

  await openMenu(page, "Lena Leaver");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  const drawer = page.getByRole("dialog", { name: "Hand over Lena Leaver's work" });
  await drawer.getByRole("combobox", { name: /New control owner/ }).click();
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await drawer.getByRole("combobox", { name: /New evidence request assignee/ }).click();
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await drawer.getByRole("textbox", { name: /Reason/ }).fill("Leaving the company");
  await drawer.getByRole("button", { name: "Hand over and deactivate" }).click();

  await expect(drawer.getByText("Lena Leaver is still active.")).toBeVisible();
  await expect(drawer.getByText("Nothing is left to hand over.")).toBeVisible();
  await expect(drawer.getByRole("combobox")).toHaveCount(0);
  await expect(drawer.getByRole("checkbox")).toHaveCount(0);
  await expect(drawer.getByRole("textbox", { name: /Reason/ })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Hand over and deactivate" })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Deactivate member" }).click();

  await expect(drawer).toBeHidden();
  expect(writes.map((write) => write.path)).toEqual(["/api/members/lena/handover", "/api/members/lena/deactivate"]);
  expect(writes[1]?.body).toEqual({ workspaceId: operator.workspaceId, memberId: operator.memberId, requestId });
  const row = memberList(page).getByRole("row").filter({ hasText: "Lena Leaver" });
  await showDeactivated(page);
  await expect(row.getByText("Ended")).toBeVisible();
});

test("an item can take its own new owner beside its group's, and only the items no choice covers need leaving", async ({ page }) => {
  await mockSession(page);
  await mockHandoverOwners(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, omar, lena], writes, {}, { lena: lenasWork() });
  await page.goto("/?view=members");

  await openMenu(page, "Lena Leaver");
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  const drawer = page.getByRole("dialog", { name: "Hand over Lena Leaver's work" });

  // An evidence request given its own owner counts as handed over although its group has none.
  await drawer.getByRole("button", { name: "1 evidence request" }).click();
  await drawer.getByRole("button", { name: "Choose owner for Quarterly access list" }).click();
  await drawer.getByRole("combobox", { name: /New owner of Quarterly access list/ }).click();
  await page.getByRole("option", { name: /Tess Tester/ }).click();
  await expect(drawer.getByRole("checkbox", { name: "Leave 2 items without an active owner" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Hand over and deactivate" })).toBeDisabled();

  // A group's owner covers its items; one item can still take another owner, and go back to the group's.
  await drawer.getByRole("combobox", { name: /New control owner/ }).click();
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await expect(drawer.getByRole("checkbox", { name: /^Leave / })).toHaveCount(0);
  await drawer.getByRole("button", { name: "2 controls" }).click();
  await drawer.getByRole("button", { name: "Choose owner for Backups" }).click();
  await drawer.getByRole("combobox", { name: /New owner of Backups/ }).click();
  await page.getByRole("option", { name: /Tess Tester/ }).click();
  await drawer.getByRole("button", { name: "Choose owner for Access reviews" }).click();
  await drawer.getByRole("combobox", { name: /New owner of Access reviews/ }).click();
  await page.getByRole("option", { name: /Tess Tester/ }).click();
  await drawer.getByRole("button", { name: "Use group owner for Access reviews" }).click();
  await expect(drawer.getByRole("combobox", { name: /New owner of Access reviews/ })).toHaveCount(0);

  await drawer.getByRole("textbox", { name: /Reason/ }).fill("Leaving the company");
  await drawer.getByRole("button", { name: "Hand over and deactivate" }).click();

  await expect(drawer).toBeHidden();
  expect(writes.map((write) => write.path)).toEqual(["/api/members/lena/handover"]);
  expect(writes[0]?.body).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId, reason: "Leaving the company",
    assignments: [
      { kind: "control", ownerMemberId: "omar" },
      { kind: "control", id: "12", ownerMemberId: "tess" },
      { kind: "evidence_request", id: "21", parentId: "11", ownerMemberId: "tess" },
    ],
    memberChange: { action: "deactivate" },
  });
});

test("with identity sign-in, a member added without a subject gets an invitation link", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, tester], writes);
  await page.route(membersPath, (route) => {
    if (route.request().method() === "POST") return route.fallback();
    return route.fulfill({ json: memberDirectory(operator, [owner, tester], { signInMethod: "oidc" }) });
  });
  await page.goto("/?view=members");
  await page.getByRole("button", { name: "Add member", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add member" });
  await dialog.getByRole("textbox", { name: /Display name/ }).fill("Iris Identity");
  await dialog.getByRole("combobox", { name: /Role/ }).click();
  await page.getByRole("option", { name: "Participant" }).click();
  await dialog.getByRole("button", { name: "Add member" }).click();

  const linkDialog = page.getByRole("alertdialog", { name: "Invitation link for Iris Identity" });
  await expect(linkDialog.getByText(code)).toBeVisible();
  expect(writes.at(-1)?.body).toMatchObject({ displayName: "Iris Identity", oidcSubject: null });
});

test("the directory and member details include the custom role", async ({ page }) => {
  await mockSession(page);
  await mockDirectory(page, [owner, { ...omar, customRoleName: "Decisions" }]);
  await page.goto("/?view=members");
  const label = "Control owner, Custom role · Decisions";
  await expect(page.getByRole("table").getByText(label)).toBeVisible();
  await page.getByRole("link", { name: "Omar Haddad" }).click();
  await expect(page.getByText(label, { exact: true }).last()).toBeVisible();
  await expect(page.getByText(label, { exact: true })).toHaveCount(2);
});

test("operators add several people from a pasted list, and each is emailed or shown their link once", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner], writes);
  const sent: unknown[] = [];
  await page.route("**/api/invitations/email", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { available: true } });
    sent.push(route.request().postDataJSON());
    return sent.length === 1
      ? route.fulfill({ status: 204 })
      : route.fulfill({ status: 502, json: { error: "invitation_email_failed" } });
  });
  await page.goto("/?view=members");
  const table = memberList(page);
  await page.getByRole("button", { name: "Add member", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add member" });
  await dialog.getByRole("radio", { name: "Several people" }).click();
  await dialog.getByRole("textbox", { name: /People/ }).fill(
    "Ada Lovelace, ada@example.test\ngrace.hopper@example.test\nnot an address\nADA@example.test",
  );
  await expect(dialog.getByText("2 lines skipped")).toBeVisible();
  await dialog.getByRole("combobox", { name: /Role/ }).click();
  await page.getByRole("option", { name: "Participant" }).click();
  await dialog.getByRole("button", { name: "Add 2 members" }).click();

  const results = page.getByRole("alertdialog", { name: "2 members added" });
  await expect(results.getByText("1 invitation was emailed.")).toBeVisible();
  await expect(results.getByRole("group", { name: /Invitation link for Grace Hopper/ })).toBeVisible();
  await expect(results.getByRole("button", { name: "Done" })).toBeDisabled();
  expect(writes.filter((write) => write.path === "/api/members").map((write) => write.body)).toEqual([
    expect.objectContaining({ displayName: "Ada Lovelace", contactEmail: "ada@example.test", role: "participant" }),
    expect.objectContaining({ displayName: "Grace Hopper", contactEmail: "grace.hopper@example.test", role: "participant" }),
  ]);
  expect(sent).toEqual([{ code }, { code }]);
  await results.getByRole("checkbox", { name: "I copied this link" }).check();
  await results.getByRole("button", { name: "Done" }).click();
  await expect(results).toBeHidden();
  await expect(table.getByText("Ada Lovelace")).toBeVisible();
  await expect(table.getByText("Grace Hopper")).toBeVisible();
  await expect(page.getByRole("button", { name: "Add member", exact: true })).toBeFocused();
});

test("a pending invitation is revoked from the member's menu", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner, tester], writes);
  await page.goto("/?view=members");

  await openMenu(page, "Tess Tester");
  await expect(page.getByRole("menuitem", { name: "Resend invitation" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Deactivate" })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Revoke invitation" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Revoke the invitation for Tess Tester?" });
  await confirm.getByRole("button", { name: "Revoke invitation" }).click();
  await expect(confirm).toBeHidden();
  expect(writes.map((write) => write.path)).toEqual(["/api/members/tess/deactivate"]);
  await showDeactivated(page);
  await expect(memberList(page).getByRole("row").filter({ hasText: "Tess Tester" })
    .getByText("Ended")).toBeVisible();
});

test("with identity sign-in, the member list says whether each member's latest sign-in used a second factor", async ({ page }) => {
  await mockSession(page);
  const omarSignedIn: Row = { ...omar, lastSignedInAt: "2026-12-02T09:15:00Z", secondFactor: false };
  await page.route(membersPath, (route) => route.fulfill({
    json: memberDirectory(operator, [{ ...owner, secondFactor: true }, omarSignedIn, tester], { signInMethod: "oidc" }),
  }));
  await page.goto("/?view=members");
  const table = memberList(page);
  await expect(table.getByRole("columnheader", { name: "Two-factor" }).first()).toBeVisible();
  await expect(table.getByRole("row").filter({ hasText: "Olivia Operator" }).getByRole("cell", { name: "Used", exact: true })).toBeVisible();
  await expect(table.getByRole("row").filter({ hasText: "Omar Haddad" }).getByRole("cell", { name: "Not used", exact: true })).toBeVisible();
});

test("a pasted person who is already a member is listed as not added, and the others are added", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockDirectory(page, [owner], writes);
  await page.route(membersPath, (route) => {
    const body = route.request().method() === "POST" ? route.request().postDataJSON() as { contactEmail?: string } : null;
    if (body?.contactEmail === "olivia@example.test") {
      return route.fulfill({ status: 409, json: { error: "member_exists" } });
    }
    return route.fallback();
  });
  await page.goto("/?view=members");
  await page.getByRole("button", { name: "Add member", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add member" });
  await dialog.getByRole("radio", { name: "Several people" }).click();
  await dialog.getByRole("textbox", { name: /People/ }).fill("olivia@example.test\nAda Lovelace, ada@example.test");
  await dialog.getByRole("combobox", { name: /Role/ }).click();
  await page.getByRole("option", { name: "Participant" }).click();
  await dialog.getByRole("button", { name: "Add 2 members" }).click();

  const results = page.getByRole("alertdialog", { name: "1 member added" });
  await expect(results.getByText(/olivia@example\.test: .*already a member/)).toBeVisible();
  await expect(results.getByRole("group", { name: /Invitation link for Ada Lovelace/ })).toBeVisible();
});
