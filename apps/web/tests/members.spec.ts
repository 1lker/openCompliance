import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { listedMember, memberDirectory, memberList, showDeactivated, type MemberFixture } from "./support/memberList";

type Row = MemberFixture;
type Add = components["schemas"]["AddMember"];
type OwnedGroup = components["schemas"]["OwnedWorkGroup"];
const membersPath = /\/api\/members(?:\?|$)/;
const operator = { workspaceId: "members-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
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
  const heading = page.getByRole("heading", { name: "Members", exact: true, level: 1 });
  await expect(heading).toBeVisible();
  if ((page.viewportSize()?.width ?? 1440) < 640) {
    // A full-screen Settings sheet shares the page heading even with an action beside it.
    await expect(heading).toHaveCSS("font-size", "22px");
    await expect(heading).toHaveCSS("line-height", "28px");
    await expect.poll(() => heading.boundingBox()).toMatchObject({ x: 24, y: 72 });
  }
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
