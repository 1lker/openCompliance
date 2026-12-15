import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { notifications } from "./support/toast";

type Schemas = components["schemas"];

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const priya = { id: "priya-shah", displayName: "Priya Shah" };

function item(extra: Partial<Schemas["OffboardingItem"]>): Schemas["OffboardingItem"] {
  return {
    key: "system:4", kind: "system", name: "Payroll portal", targetName: null, provider: null, systemId: "4",
    state: "overdue", evidence: "not_verified", removedOn: null, observedAt: null, observedCheckId: null,
    lastActiveAt: null, confirmation: null, deadlineOn: "2026-12-02", owner: null, ownerEligible: null, dueOffsetDays: null, evidenceRequired: true,
    ...extra,
  };
}

function record(id: string, name: string, items: Schemas["OffboardingItem"][], extra: Partial<Schemas["OffboardingRecord"]> = {}): Schemas["OffboardingRecord"] {
  const count = (state: Schemas["OffboardingState"]) => items.filter((entry) => entry.state === state).length;
  const order: Schemas["OffboardingState"][] = ["overdue", "late", "open", "on_time"];
  return {
    id,
    person: { id: `${id}0`, displayName: name, email: `${name.split(" ")[0]!.toLowerCase()}@northwind.example`, department: "Sales" },
    leftOn: "2026-12-01",
    recordedAt: "2026-12-01T12:00:00Z",
    reason: "Left in the HR roster",
    deadlineOn: "2026-12-02",
    state: order.find((state) => count(state) > 0) ?? "on_time",
    counts: { systems: items.length, onTime: count("on_time"), late: count("late"), open: count("open"), overdue: count("overdue") },
    items,
    ...extra,
  };
}

async function routeBasics(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

test("the Leavers tab shows each leaver's proof per system, filters by state, and confirms a removal by hand", async ({ page }) => {
  await routeBasics(page);
  const reads: string[] = [];
  const writes: Array<{ path: string; body: unknown }> = [];
  const google = item({
    key: "connector:google_workspace/google-workspace.leavers-suspended/C01", kind: "connector", name: "Google Workspace",
    targetName: "northwind.example", provider: "google_workspace", systemId: null, state: "on_time", evidence: "observed",
    removedOn: "2026-12-01", observedAt: "2026-12-01T02:00:00Z", observedCheckId: "google-leavers-suspended-1",
  });
  let lena = record("7", "Lena Ortiz", [google, item({})]);
  const omar = record("8", "Omar Haddad", [item({
    key: "connector:slack/slack.leavers-deactivated/T01", kind: "connector", name: "Slack", targetName: "Northwind",
    provider: "slack", systemId: null, state: "late", evidence: "observed", removedOn: "2026-11-20",
    observedAt: "2026-11-20T08:00:00Z", observedCheckId: "slack-1",
  })], { leftOn: "2026-11-10", deadlineOn: "2026-11-11" });

  await page.route(/\/api\/program\/offboarding(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    reads.push(url.search);
    const state = url.searchParams.get("state");
    const all = [lena, omar];
    const records = state ? all.filter((entry) => entry.state === state) : all;
    return route.fulfill({
      json: {
        access: operator,
        settings: { removalDays: 1, isDefault: true },
        systems: [{ id: "4", name: "Payroll portal", kind: "system", owner: null, ownerEligible: null, dueOffsetDays: null, evidenceRequired: true, createdAt: "2026-11-01T09:00:00Z", archivedAt: null }],
        connectors: [],
        records,
        total: records.length,
        page: 1,
        pageSize: 50,
        summary: {
          leavers: 2,
          overdue: all.filter((entry) => entry.state === "overdue").length,
          late: all.filter((entry) => entry.state === "late").length,
          open: 0,
          onTime: all.filter((entry) => entry.state === "on_time").length,
        },
      },
    });
  });
  await page.route("**/api/program/offboarding/7/confirmations", (route) => {
    const body = route.request().postDataJSON() as Record<string, string>;
    writes.push({ path: "/api/program/offboarding/7/confirmations", body });
    lena = record("7", "Lena Ortiz", [google, item({
      state: "on_time", evidence: "confirmed", removedOn: body.removedOn ?? null,
      confirmation: { id: "21", removedOn: body.removedOn!, reference: body.reference!, confirmedBy: priya, confirmedAt: "2026-12-14T09:00:00Z" },
    })]);
    return route.fulfill({ status: 201, json: { access: operator, record: lena } });
  });

  await page.goto("/people?tab=leavers");
  await expect(page.getByRole("heading", { level: 1, name: "People" })).toBeVisible();
  const list = page.getByRole("table", { name: "Leavers" });
  await expect(list.getByRole("link")).toHaveText(["Lena Ortiz", "Omar Haddad"]);
  await expect(list.getByText("1 of 2 systems removed")).toBeVisible();

  await page.getByRole("link", { name: /Removed late/ }).click();
  await expect(list.getByRole("link")).toHaveText(["Omar Haddad"]);
  expect(reads.at(-1)).toBe("?state=late");
  await expect(page).toHaveURL(/\/people\?tab=leavers&state=late$/);

  await page.goto("/people?tab=leavers");
  await list.getByRole("link", { name: "Lena Ortiz" }).click();
  const peek = page.getByRole("dialog", { name: "Lena Ortiz" });
  const systems = peek.getByRole("list", { name: "Systems" });
  await expect(systems.getByText("Payroll portal")).toBeVisible();
  await expect(systems.getByText("Google Workspace · northwind.example")).toBeVisible();

  await peek.getByRole("button", { name: "Actions for Payroll portal" }).click();
  await page.getByRole("menuitem", { name: "Confirm removal" }).click();
  const dialog = page.getByRole("dialog", { name: "Confirm access removed" });
  await expect(dialog.getByRole("button", { name: "Confirm removal" })).toBeDisabled();
  await dialog.getByRole("textbox", { name: "Reference" }).fill("IT-1042");
  await dialog.getByRole("button", { name: "Confirm removal" }).click();
  await expect(notifications(page)).toContainText("Removal confirmed.");
  expect(writes).toHaveLength(1);
  expect(writes[0]!.body).toMatchObject({
    workspaceId: "northwind", memberId: "priya-shah", itemKey: "system:4", reference: "IT-1042",
  });
  await expect(peek.getByText("Ref. IT-1042")).toBeVisible();
});

test("the Leavers tab exports the period's leavers as CSV", async ({ page }) => {
  await routeBasics(page);
  await page.route(/\/api\/program\/offboarding(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator, settings: { removalDays: 1, isDefault: true }, systems: [], connectors: [], records: [],
      total: 0, page: 1, pageSize: 50, summary: { leavers: 0, overdue: 0, late: 0, open: 0, onTime: 0 },
    },
  }));
  const exports: string[] = [];
  await page.route(/\/api\/program\/offboarding\/export/, (route) => {
    exports.push(new URL(route.request().url()).search);
    return route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": "attachment; filename=\"leavers-2025-01-01-to-2025-12-31.csv\"" },
      body: "Leaver,Email\r\n",
    });
  });

  await page.goto("/people?tab=leavers&period=last_year");
  await expect(page.getByText(/When someone leaves the directory/)).toHaveCount(0);
  await expect(page.getByText("No leavers match the filters.")).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV" }).click();
  expect((await download).suggestedFilename()).toBe("leavers-2025-01-01-to-2025-12-31.csv");
  const year = new Date().getUTCFullYear() - 1;
  expect(exports).toEqual([`?from=${year}-01-01&to=${year}-12-31`]);
});

test("a manager creates a checklist item and confirms it without optional evidence", { tag: "@matrix" }, async ({ page }) => {
  await routeBasics(page);
  const system = {
    id: "4", name: "Laptop return", kind: "checklist", owner: priya, ownerEligible: true, dueOffsetDays: 7,
    evidenceRequired: false, createdAt: "2026-12-01T13:00:00Z", archivedAt: null,
  } as const;
  const task = item({ ...system, deadlineOn: "2026-12-08", state: "open" });
  let created = false;
  let leaver = record("7", "Lena Ortiz", []);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: {
    access: operator, memberIds: [priya.id], members: [{ memberId: priya.id, displayName: priya.displayName }], nextAfter: null,
  } }));
  await page.route(/\/api\/program\/offboarding(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, settings: { removalDays: 1, isDefault: true }, systems: created ? [system] : [], connectors: [],
    records: [leaver], total: 1, page: 1, pageSize: 50,
    summary: { leavers: 1, overdue: 0, late: 0, open: Number(leaver.state === "open"), onTime: Number(leaver.state === "on_time") },
  } }));
  await page.route("**/api/program/offboarding/systems", (route) => {
    created = true;
    return route.fulfill({ status: 201, json: { access: operator, system } });
  });
  await page.route("**/api/program/offboarding/8/confirmations", (route) => {
    const { removedOn, reference } = route.request().postDataJSON() as { removedOn: string; reference: string };
    leaver = record("8", "Lee Example", [item({
      ...task, state: "on_time", evidence: "confirmed", removedOn,
      confirmation: { id: "25", removedOn, reference, confirmedBy: priya, confirmedAt: "2026-12-08T09:00:00Z" },
    })], { recordedAt: "2026-12-01T14:00:00Z" });
    return route.fulfill({ status: 201, json: { access: operator, record: leaver } });
  });

  await page.goto("/people?tab=leavers");
  await page.getByRole("button", { name: "Systems & deadline" }).click();
  const settings = page.getByRole("dialog", { name: "Systems & deadline" });
  await settings.getByRole("button", { name: "Add checklist item" }).click();
  const form = page.getByRole("dialog", { name: "Add checklist item" });
  await form.getByRole("textbox", { name: "Name" }).fill(system.name);
  await form.getByRole("combobox", { name: "Owner" }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  const days = form.getByRole("textbox", { name: "Days after the end date" });
  const add = form.getByRole("button", { name: "Add checklist item" });
  await days.fill("366");
  await expect(add).toBeDisabled();
  await days.fill("7");
  await form.getByRole("checkbox", { name: "Require evidence" }).click();
  const request = page.waitForRequest("**/api/program/offboarding/systems");
  await add.click();
  expect((await request).postDataJSON()).toMatchObject({
    kind: "checklist", name: system.name, ownerMemberId: priya.id, dueOffsetDays: 7, evidenceRequired: false,
  });
  await expect(page.getByRole("dialog", { name: "Offboarding settings" }).getByText(system.name, { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  // A departure recorded after setup receives the new task.
  leaver = record("8", "Lee Example", [task], { recordedAt: "2026-12-01T14:00:00Z" });
  await page.reload();
  await page.getByRole("link", { name: "Lee Example" }).click();
  const peek = page.getByRole("dialog", { name: "Lee Example" });
  await expect(peek.getByText(/Owner Priya Shah/)).toBeVisible();
  await peek.getByRole("button", { name: "Actions for Laptop return" }).click();
  await page.getByRole("menuitem", { name: "Confirm completion" }).click();
  const confirm = page.getByRole("dialog", { name: "Confirm completion" });
  await confirm.getByRole("button", { name: "Confirm completion" }).click();
  await expect(peek).toContainText("1 of 1 completed");
  await peek.getByRole("button", { name: "Actions for Laptop return" }).click();
  await expect(page.getByRole("menuitem", { name: "Withdraw confirmation" })).toBeVisible();
});

test("missing checklist proof fails closed and retry restores settings", async ({ page }) => {
  await routeBasics(page);
  let broken = true;
  await page.route(/\/api\/program\/offboarding(?:\?|$)/, (route) => {
    const incomplete = item({
      kind: "checklist", owner: priya, ownerEligible: true, dueOffsetDays: 1, state: "on_time", evidence: "confirmed",
      removedOn: "2026-12-02", confirmation: null,
    });
    const records = broken ? [record("7", "Lena Ortiz", [incomplete])] : [];
    return route.fulfill({ json: {
      access: operator, settings: { removalDays: 1, isDefault: true }, systems: [], connectors: [],
      records, total: records.length, page: 1, pageSize: 50,
      summary: { leavers: records.length, overdue: 0, late: 0, open: 0, onTime: records.length },
    } });
  });
  await page.goto("/people?tab=leavers");
  await expect(page.getByRole("alert").filter({ hasText: "Could not load leavers" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Systems & deadline" })).toBeDisabled();
  broken = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByText(/When someone leaves the directory/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Systems & deadline" }).first()).toBeEnabled();
});
