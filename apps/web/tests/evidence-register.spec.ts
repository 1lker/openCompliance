import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { UNNAMED_PERSON_LABEL } from "../src/ui/personName";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

type Schemas = components["schemas"];
type Row = Schemas["RegisterRequest"];
const operator = { workspaceId: "register-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");
const marco = person("marco-alvarez", "Marco Alvarez", false);

/** A UTC day `days` from today, as the due date field takes it. */
function utcDay(days: number) {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

function row(id: string, fields: Partial<Row>): Row {
  return {
    id, controlId: "41", controlRevision: 1, controlTitle: "Access reviews", prompt: `Provide access review export ${id}`,
    assigneeMemberId: operator.memberId, assigneeActive: true, assignee: person(operator.memberId, "Dana Lee"),
    dueOn: "2026-12-20", state: "never_provided", awaitingSubmission: true,
    requirements: [{ packId: "7", framework: "SOC 2", slug: "aicpa-soc2-security", origin: "shipped", identifier: "CC6.1" }], lastSubmittedAt: null,
    ...fields,
  };
}

const rows: Row[] = [
  row("1", { state: "overdue", dueOn: "2026-12-01", assigneeMemberId: marco.id, assigneeActive: false, assignee: marco }),
  row("2", { state: "overdue", dueOn: "2026-12-02" }),
  row("3", { state: "stale", controlId: "42", controlTitle: "Backups", dueOn: "2026-12-12" }),
  row("4", { state: "never_provided", dueOn: "2026-12-20" }),
  row("5", { state: "collected", awaitingSubmission: false, lastSubmittedAt: "2026-12-04T10:00:00Z", dueOn: "2026-12-24" }),
];

function counts(list: Row[]) {
  const of = (state: Row["state"]) => list.filter((entry) => entry.state === state).length;
  return {
    collected: of("collected"), dueSoon: of("due_soon"), overdue: of("overdue"), stale: of("stale"),
    neverProvided: of("never_provided"), total: list.length,
  };
}

/** Answers the register the way the API filters it, and records every query it was asked. */
async function mockRegister(page: Page, list: () => Row[] = () => rows, options: {
  access?: WorkspaceAccess;
  owners?: Schemas["PersonRef"][];
  nextAfter?: Schemas["RegisterCursor"] | null;
  matching?: number;
} = {}) {
  const queries: URLSearchParams[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: options.access ?? operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/workspace\/evidence-requests(\?|$)/, (route) => {
    const query = new URL(route.request().url()).searchParams;
    queries.push(query);
    const states = query.get("state")?.split(",");
    const owners = query.get("owner")?.split(",");
    const search = query.get("q")?.trim().toLowerCase() ?? "";
    const byFacet = list().filter((entry) => {
      const ownerOk = !owners || owners.includes(entry.assigneeMemberId) || (owners.includes("none") && !entry.assigneeActive);
      const searchOk = !search
        || entry.prompt.toLowerCase().includes(search)
        || entry.controlTitle.toLowerCase().includes(search)
        || entry.requirements.some((req) =>
          req.identifier.toLowerCase().includes(search) || req.framework.toLowerCase().includes(search));
      return ownerOk && searchOk;
    });
    const matching = byFacet.filter((entry) => !states || states.includes(entry.state));
    return route.fulfill({ json: {
      access: operator, asOf: "2026-12-06", counts: counts(byFacet), matching: options.matching ?? matching.length,
      requests: matching, nextAfter: options.nextAfter ?? null,
      owners: options.owners ?? [person(operator.memberId, "Dana Lee"), priya],
      controls: [{ id: "41", title: "Access reviews" }, { id: "42", title: "Backups" }],
      frameworks: [{ id: "7", name: "SOC 2", slug: "aicpa-soc2-security", origin: "shipped" }],
    } });
  });
  return queries;
}

function table(page: Page) {
  return page.getByRole("table", { name: "Evidence requests", exact: true });
}

test("lists every request with counts that add up and filters overdue requests that have no owner", async ({ page }) => {
  const queries = await mockRegister(page);
  await page.goto("/evidence?section=requests");
  await expect(table(page).getByRole("row")).toHaveCount(rows.length + 1);
  // No duplicate state-counts strip above the filter bar; counts live inside the State filter options.
  await expect(page.getByRole("group", { name: "Requests by state" })).toHaveCount(0);
  await expect(table(page).getByRole("columnheader", { name: "Owner", exact: true })).toHaveCount(0);
  await expect(table(page).getByRole("row", { name: new RegExp(rows[1]!.prompt) })).toContainText("Dana Lee");
  await expect(page.getByRole("link", { name: "Requests", exact: true })).toHaveAttribute("aria-current", "page");

  await page.getByRole("combobox", { name: "State" }).click();
  const stateOptions = page.getByRole("option");
  await expect(stateOptions).toHaveCount(5);
  const shown = await stateOptions.allTextContents();
  expect(shown.map((entry) => Number(entry.match(/\((\d+)\)$/)?.[1] ?? 0)).reduce((sum, value) => sum + value, 0)).toBe(rows.length);
  await expect(page.getByRole("option", { name: "Due soon (0)", exact: true })).toBeVisible();
  await page.getByRole("option", { name: "Overdue (2)", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("combobox", { name: "State" })).toContainText("Overdue");
  await expect(page).toHaveURL(/state=overdue/);
  await page.getByRole("combobox", { name: "Owner" }).click();
  await page.getByRole("option", { name: "No owner", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/owner=none/);
  await expect(table(page).getByRole("row")).toHaveCount(2);
  await expect(table(page).getByRole("link", { name: rows[0]!.prompt, exact: true })).toHaveAttribute(
    "href", new RegExp(`section=requests.*peek=request%3A${rows[0]!.controlId}%3A${rows[0]!.id}`));
  const last = queries.at(-1)!;
  expect(last.get("state")).toBe("overdue");
  expect(last.get("owner")).toBe("none");

  // The URL keeps the filters: a reload reads the same list.
  await page.reload();
  await expect(table(page).getByRole("row")).toHaveCount(2);
  expect(queries.at(-1)!.get("owner")).toBe("none");
});

test("a request nobody owns says No owner as something to act on while it is open, and plainly once it is collected", async ({ page }) => {
  const collectedUnowned = row("6", {
    state: "collected", awaitingSubmission: false, lastSubmittedAt: "2026-12-04T10:00:00Z",
    assigneeMemberId: marco.id, assigneeActive: false, assignee: marco,
  });
  await mockRegister(page, () => [...rows, collectedUnowned]);
  await page.goto("/evidence?section=requests");
  const unowned = table(page).getByRole("row", { name: new RegExp(rows[0]!.prompt) });
  await expect(unowned.locator('[data-status-form="attention"]', { hasText: "No owner" })).toHaveCount(1);
  const owned = table(page).getByRole("row", { name: new RegExp(rows[1]!.prompt) });
  await expect(owned).toContainText("Dana Lee");
  await expect(owned.locator('[data-status-form="attention"]', { hasText: "Dana Lee" })).toHaveCount(0);
  await expect(owned.getByText("No owner")).toHaveCount(0);
  const collected = table(page).getByRole("row", { name: new RegExp(collectedUnowned.prompt) });
  await expect(collected).toContainText("No owner");
  await expect(collected.locator('[data-status-form="attention"]')).toHaveCount(0);
});

test("reassigns three selected requests in one step, then reads the register again", async ({ page }) => {
  let reassigned = false;
  const queries = await mockRegister(page, () => reassigned
    ? rows.map((entry) => (["2", "3", "4"].includes(entry.id) ? { ...entry, assigneeMemberId: priya.id, assignee: priya } : entry))
    : rows);
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  const writes: Schemas["BulkReassign"][] = [];
  await page.route("**/api/workspace/evidence-requests/reassign", (route) => {
    const body = route.request().postDataJSON() as Schemas["BulkReassign"];
    writes.push(body);
    reassigned = true;
    return route.fulfill({ status: 201, json: { access: operator, updated: body.requests, skipped: [] } });
  });
  await page.goto("/evidence?section=requests");
  const list = table(page);
  await expect(list.getByRole("row")).toHaveCount(rows.length + 1);
  // An answered request waits for nothing, so it cannot be selected.
  await expect(list.getByRole("checkbox", { name: rows[4]!.prompt })).toHaveCount(0);
  for (const id of ["2", "3", "4"]) await list.getByRole("checkbox", { name: `Provide access review export ${id}` }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected requests" });
  await expect(toolbar).toContainText("3");
  await toolbar.getByRole("button", { name: "Reassign", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign evidence requests" });
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByLabel("Reason").fill("Priya runs the access review this quarter.");
  const reads = queries.length;
  await dialog.getByRole("button", { name: "Reassign 3 requests", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    workspaceId: operator.workspaceId, memberId: operator.memberId, assigneeMemberId: priya.id,
    reason: "Priya runs the access review this quarter.",
    requests: [{ controlId: "41", id: "2" }, { controlId: "42", id: "3" }, { controlId: "41", id: "4" }],
  });
  await expect.poll(() => queries.length).toBeGreaterThan(reads);
  // The selection ends with the action.
  await expect(toolbar).toHaveCount(0);
  await expect(list.getByRole("row", { name: /export 3/ })).toContainText(priya.displayName);
});

test("gives the selected requests a new due date and names the ones left as they were", async ({ page }) => {
  await mockRegister(page);
  const writes: Schemas["BulkDueDate"][] = [];
  await page.route("**/api/workspace/evidence-requests/due-date", (route) => {
    const body = route.request().postDataJSON() as Schemas["BulkDueDate"];
    writes.push(body);
    return route.fulfill({ status: 201, json: { access: operator, updated: [body.requests![0]],
      skipped: [{ ...body.requests![1]!, reason: "not_open" }] } });
  });
  await page.goto("/evidence?section=requests");
  const list = table(page);
  await list.getByRole("checkbox", { name: rows[1]!.prompt }).check();
  await list.getByRole("checkbox", { name: rows[3]!.prompt }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Change due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change due date" });
  const submit = dialog.getByRole("button", { name: "Change 2 due dates", exact: true });
  await submit.click();
  expect(writes).toHaveLength(0);
  // A day before today is refused here, as the API refuses it.
  await dialog.getByLabel("New due date (UTC)").fill(utcDay(-1));
  await dialog.getByLabel("Reason").fill("The audit moved.");
  await submit.click();
  await expect(dialog.getByLabel("New due date (UTC)")).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  const dueOn = utcDay(40);
  await dialog.getByLabel("New due date (UTC)").fill(dueOn);
  await submit.click();
  await expect(dialog).toHaveCount(0);
  expect(writes[0]).toMatchObject({ dueOn, reason: "The audit moved.",
    requests: [{ controlId: "41", id: "2" }, { controlId: "41", id: "4" }] });
  // The request the server left as it was is named above the list.
  await expect(page.getByText(`${rows[3]!.prompt}:`)).toBeVisible();
});

test("a failed bulk action changes nothing and keeps the selection", async ({ page }) => {
  await mockRegister(page);
  await page.route("**/api/workspace/evidence-requests/due-date", (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  await page.goto("/evidence?section=requests");
  const list = table(page);
  await list.getByRole("checkbox", { name: rows[1]!.prompt }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Change due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change due date" });
  await dialog.getByLabel("New due date (UTC)").fill(utcDay(40));
  await dialog.getByLabel("Reason").fill("The audit moved.");
  await dialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(dialog.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(list.getByRole("checkbox", { name: rows[1]!.prompt })).toBeChecked();
});

test("a member whose capabilities stop at their own controls sees no Requests tab and cannot open the register", async ({ page }) => {
  const controlOwner: WorkspaceAccess = {
    ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  const queries = await mockRegister(page, () => rows, { access: controlOwner });
  await page.route(/\/api\/documents(\?|$)/, (route) => route.fulfill({ json: { access: controlOwner, documents: [], total: 0, nextBefore: null, limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } } }));
  await page.goto("/evidence?section=documents");
  await expect(page.getByRole("link", { name: "Documents", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Requests", exact: true })).toHaveCount(0);
  await page.goto("/evidence?section=requests");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  expect(queries).toHaveLength(0);
});

test("one owner can take over requests that others and they themselves hold", async ({ page }) => {
  const list = [...rows, row("6", { assigneeMemberId: priya.id, assignee: priya })];
  await mockRegister(page, () => list);
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  const writes: Schemas["BulkReassign"][] = [];
  await page.route("**/api/workspace/evidence-requests/reassign", (route) => {
    const body = route.request().postDataJSON() as Schemas["BulkReassign"];
    writes.push(body);
    return route.fulfill({ status: 201, json: { access: operator, updated: [body.requests![0]],
      skipped: [{ ...body.requests![1]!, reason: "unchanged" }] } });
  });
  await page.goto("/evidence?section=requests");
  for (const id of ["4", "6"]) await table(page).getByRole("checkbox", { name: `Provide access review export ${id}` }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Reassign", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign evidence requests" });
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByLabel("Reason").fill("Priya holds every access review now.");
  await dialog.getByRole("button", { name: "Reassign 2 requests", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ assigneeMemberId: priya.id, requests: [{ controlId: "41", id: "4" }, { controlId: "41", id: "6" }] });
});

test("a request left as it was keeps its name after the register is read again without it", async ({ page }) => {
  let answered = false;
  await mockRegister(page, () => (answered ? rows.filter((entry) => entry.id !== "4") : rows));
  await page.route("**/api/workspace/evidence-requests/due-date", (route) => {
    const body = route.request().postDataJSON() as Schemas["BulkDueDate"];
    answered = true;
    return route.fulfill({ status: 201, json: { access: operator, updated: [],
      skipped: body.requests!.map((key) => ({ ...key, reason: "not_open" })) } });
  });
  await page.goto("/evidence?section=requests");
  await table(page).getByRole("checkbox", { name: rows[3]!.prompt }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Change due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change due date" });
  await dialog.getByLabel("New due date (UTC)").fill(utcDay(40));
  await dialog.getByLabel("Reason").fill("The audit moved.");
  await dialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(table(page).getByRole("row")).toHaveCount(rows.length);
  await expect(page.getByText(`${rows[3]!.prompt}:`)).toBeVisible();
  // Nothing changed, so nothing is reported as changed.
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
});

/** Reads the register again without `gone`, as it reads when the tab is focused again after someone else answered it. */
async function readAgainWithout(page: Page, queries: URLSearchParams[], answered: () => void, prompt: string) {
  answered();
  const reads = queries.length;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => queries.length).toBeGreaterThan(reads);
  await expect(table(page).getByRole("row", { name: new RegExp(prompt) })).toHaveCount(0);
}

test("a reassign dialog keeps the request it was opened for when the register is read again without it", async ({ page }) => {
  let gone = false;
  const queries = await mockRegister(page, () => (gone ? rows.filter((entry) => entry.id !== "4") : rows));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  const writes: Schemas["BulkReassign"][] = [];
  await page.route("**/api/workspace/evidence-requests/reassign", (route) => {
    const body = route.request().postDataJSON() as Schemas["BulkReassign"];
    writes.push(body);
    return route.fulfill({ status: 201, json: { access: operator, updated: body.requests, skipped: [] } });
  });
  await page.goto("/evidence?section=requests");
  await table(page).getByRole("checkbox", { name: rows[3]!.prompt }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Reassign", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign evidence request" });
  await expect(dialog).toBeVisible();
  await readAgainWithout(page, queries, () => { gone = true; }, rows[3]!.prompt);
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByLabel("Reason").fill("Priya runs the access review this quarter.");
  await dialog.getByRole("button", { name: "Reassign request", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ assigneeMemberId: priya.id, requests: [{ controlId: "41", id: "4" }] });
});

test("a due date dialog keeps the request it was opened for when the register is read again without it", async ({ page }) => {
  let gone = false;
  const queries = await mockRegister(page, () => (gone ? rows.filter((entry) => entry.id !== "4") : rows));
  const writes: Schemas["BulkDueDate"][] = [];
  await page.route("**/api/workspace/evidence-requests/due-date", (route) => {
    const body = route.request().postDataJSON() as Schemas["BulkDueDate"];
    writes.push(body);
    return route.fulfill({ status: 201, json: { access: operator, updated: body.requests, skipped: [] } });
  });
  await page.goto("/evidence?section=requests");
  await table(page).getByRole("checkbox", { name: rows[3]!.prompt }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Change due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change due date" });
  await expect(dialog).toBeVisible();
  await readAgainWithout(page, queries, () => { gone = true; }, rows[3]!.prompt);
  const dueOn = utcDay(40);
  await dialog.getByLabel("New due date (UTC)").fill(dueOn);
  await dialog.getByLabel("Reason").fill("The audit moved.");
  await dialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ dueOn, reason: "The audit moved.", requests: [{ controlId: "41", id: "4" }] });
});

test("choosing a second state keeps the filter open and the list on screen", async ({ page }) => {
  const queries = await mockRegister(page);
  await page.goto("/evidence?section=requests");
  await expect(table(page).getByRole("row")).toHaveCount(rows.length + 1);
  await page.getByRole("combobox", { name: "State" }).click();
  await page.getByRole("option", { name: "Overdue (2)", exact: true }).click();
  await expect(page).toHaveURL(/state=overdue(&|$)/);
  await page.getByRole("option", { name: "Stale (1)", exact: true }).click();
  await expect(page).toHaveURL(/state=overdue%2Cstale|state=overdue,stale/);
  await page.keyboard.press("Escape");
  await expect(table(page).getByRole("row")).toHaveCount(4);
  expect(queries.at(-1)!.get("state")).toBe("overdue,stale");
});

test("a request keeps when it was last submitted at every width, and the register never scrolls sideways", { tag: "@narrow" }, async ({ page }) => {
  await mockRegister(page);
  await page.goto("/evidence?section=requests");
  const list = table(page);
  await expect(list.getByRole("row")).toHaveCount(rows.length + 1);
  await expect(list.getByRole("row", { name: new RegExp(rows[4]!.prompt) }).locator(`time[datetime="${rows[4]!.lastSubmittedAt}"]`))
    .toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("below 640 px the selection toolbar stays at the bottom of the screen with one action and a menu", { tag: "@narrow" }, async ({ page }) => {
  const many = Array.from({ length: 12 }, (_, index) => row(String(index + 10), { dueOn: "2026-12-20" }));
  await mockRegister(page, () => many);
  await page.goto("/evidence?section=requests");
  const last = table(page).getByRole("checkbox", { name: many.at(-1)!.prompt });
  await last.check();
  const toolbar = page.getByRole("toolbar", { name: "Selected requests" });
  await expect(toolbar).toBeVisible();
  if ((page.viewportSize()?.width ?? 1440) < 640) {
    await toolbar.getByRole("button", { name: "More actions for the selected requests" }).click();
    await page.getByRole("menuitem", { name: "Change due date" }).click();
    await expect(page.getByRole("dialog", { name: "Change due date" })).toBeVisible();
  }
});

/** 65 requests on three pages of 30, the way the API pages them by number; the last one is answered. */
async function mockPagedRegister(page: Page, options: { awaiting?: () => number } = {}) {
  const all = Array.from({ length: 65 }, (_, index) => row(String(index + 1), {
    prompt: `Provide quarterly export ${index + 1}`,
    dueOn: `2026-12-${String(10 + Math.floor(index / 5)).padStart(2, "0")}`,
    ...(index === 64 ? { state: "collected", awaitingSubmission: false, lastSubmittedAt: "2026-12-04T10:00:00Z" } : {}),
  }));
  const queries: URLSearchParams[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/workspace\/evidence-requests(\?|$)/, (route) => {
    const query = new URL(route.request().url()).searchParams;
    queries.push(query);
    const number = Number(query.get("page") ?? "1");
    const shown = all.slice((number - 1) * 30, number * 30);
    const last = shown.at(-1);
    return route.fulfill({ json: {
      access: operator, asOf: "2026-12-06", counts: counts(all), matching: all.length,
      awaitingMatching: options.awaiting?.() ?? all.length - 1,
      requests: shown,
      nextAfter: number * 30 < all.length && last ? { dueOn: last.dueOn, controlId: last.controlId, id: last.id } : null,
      owners: [person(operator.memberId, "Dana Lee"), priya],
      controls: [{ id: "41", title: "Access reviews" }], frameworks: [{ id: "7", name: "SOC 2", slug: "aicpa-soc2-security", origin: "shipped" }],
    } });
  });
  return queries;
}

type MatchingBody = {
  requestId: string;
  matching: { count: number; after?: Schemas["RegisterRequestKey"]; fingerprint?: string };
};

/** The fingerprint the mocked API gives the requests after request `id`. */
function fingerprintAfter(id: string) {
  return id.padStart(64, "0");
}

/**
 * Answers one call of a bulk action over the filters the way the API does: the first page of the waiting requests after
 * `after`, by control and request ID, how many remain after them, and their fingerprint.
 */
function matchingAnswer(body: MatchingBody) {
  const { count, after } = body.matching;
  const start = after ? Number(after.id) : 0;
  const taken = Array.from({ length: Math.min(count, 30) }, (_, index) => ({ controlId: "41", id: String(start + index + 1) }));
  const remaining = count - taken.length;
  const last = taken.at(-1)!;
  return {
    access: operator, updated: taken, skipped: [], remaining,
    nextAfter: remaining > 0 ? last : null, fingerprint: remaining > 0 ? fingerprintAfter(last.id) : null,
  };
}

/** Selects every matching request of the paged register and opens the reassign dialog with Priya and a reason filled in. */
async function reassignAllMatching(page: Page) {
  await table(page).getByRole("checkbox", { name: "Select all rows" }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected requests" });
  await toolbar.getByRole("button", { name: "Select all 64 matching", exact: true }).click();
  await toolbar.getByRole("button", { name: "Reassign", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign evidence requests" });
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByLabel("Reason").fill("Priya runs the quarterly exports.");
  return dialog;
}

test("pages forward and back by number, a reload keeps the page, and an empty later page leads back to the first", async ({ page }) => {
  const queries = await mockPagedRegister(page);
  await page.goto("/evidence?section=requests");
  const pages = page.getByRole("navigation", { name: "Evidence request pages" });
  await expect(table(page).getByRole("row")).toHaveCount(31);
  await pages.getByRole("link", { name: /next/i }).click();
  await expect(page).toHaveURL(/page=2/);
  await pages.getByRole("link", { name: /next/i }).click();
  await expect(page).toHaveURL(/page=3/);
  await expect(table(page).getByRole("row")).toHaveCount(6);
  expect(queries.at(-1)!.get("page")).toBe("3");

  // Previous goes back one page, not to the first.
  await pages.getByRole("link", { name: /previous/i }).click();
  await expect(page).toHaveURL(/page=2/);
  await expect(table(page).getByRole("link", { name: "Provide quarterly export 31", exact: true })).toBeVisible();
  expect(queries.at(-1)!.get("page")).toBe("2");
  await page.reload();
  await expect(table(page).getByRole("link", { name: "Provide quarterly export 31", exact: true })).toBeVisible();

  await page.unroute(/\/api\/workspace\/evidence-requests(\?|$)/);
  await mockRegister(page, () => [], { matching: 3 });
  await page.goto("/evidence?section=requests&page=4");
  await expect(page.getByRole("link", { name: "Go to the first page", exact: true })).toHaveAttribute("href", /section=requests$/);
});

test("after selecting the page, a bulk action takes every matching request on every page and names the count", async ({ page }) => {
  const queries = await mockPagedRegister(page);
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  const writes: MatchingBody[] = [];
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/workspace/evidence-requests/reassign", async (route) => {
    const body = route.request().postDataJSON() as MatchingBody;
    writes.push(body);
    // The second call waits, so the dialog can be seen part of the way.
    if (writes.length === 2) await held;
    return route.fulfill({ status: 201, json: matchingAnswer(body) });
  });
  await page.goto("/evidence?section=requests&state=never_provided,collected&page=2");
  const list = table(page);
  await expect(list.getByRole("row")).toHaveCount(31);
  const toolbar = page.getByRole("toolbar", { name: "Selected requests" });
  await list.getByRole("checkbox", { name: "Provide quarterly export 31" }).check();
  await expect(toolbar.getByRole("button", { name: /^Select all \d+ matching$/ })).toHaveCount(0);

  await list.getByRole("checkbox", { name: "Select all rows" }).check();
  await toolbar.getByRole("button", { name: "Select all 64 matching", exact: true }).click();
  await expect(toolbar).toContainText("All 64 matching selected");
  // The offer stays as the command that undoes it.
  await toolbar.getByRole("button", { name: "Select only this page", exact: true }).click();
  await expect(toolbar).toContainText("30 selected");
  await toolbar.getByRole("button", { name: "Select all 64 matching", exact: true }).click();

  await toolbar.getByRole("button", { name: "Reassign", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign evidence requests" });
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByLabel("Reason").fill("Priya runs the quarterly exports.");
  const reads = queries.length;
  await dialog.getByRole("button", { name: "Reassign 64 requests", exact: true }).click();
  // A page of requests per call: the dialog shows how far the run got.
  const progress = dialog.getByRole("progressbar");
  await expect(progress).toHaveAttribute("aria-valuenow", "30");
  await expect(progress).toHaveAttribute("aria-valuemax", "64");
  release();
  await expect(dialog).toHaveCount(0);
  expect(writes.map((write) => write.matching.count)).toEqual([64, 34, 4]);
  expect(writes.map((write) => write.matching.after)).toEqual([undefined, { controlId: "41", id: "30" }, { controlId: "41", id: "60" }]);
  // Each later call carries the fingerprint of the requests the previous one left.
  expect(writes.map((write) => write.matching.fingerprint)).toEqual([undefined, fingerprintAfter("30"), fingerprintAfter("60")]);
  expect(new Set(writes.map((write) => write.requestId)).size).toBe(3);
  expect(writes[0]).toMatchObject({ assigneeMemberId: priya.id, reason: "Priya runs the quarterly exports.",
    matching: { state: "never_provided,collected", count: 64 } });
  expect(writes[0]).not.toHaveProperty("requests");
  await expect(notifications(page).getByText("64 requests reassigned")).toBeVisible();
  // The register is read again, on the page it was on.
  await expect.poll(() => queries.length).toBeGreaterThan(reads);
  expect(queries.at(-1)!.get("page")).toBe("2");
  await expect(page).toHaveURL(/page=2/);
  await expect(toolbar).toHaveCount(0);
});

test("a run over every matching request that fails part of the way keeps what changed and continues from there", async ({ page }) => {
  const queries = await mockPagedRegister(page);
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  const writes: MatchingBody[] = [];
  await page.route("**/api/workspace/evidence-requests/reassign", (route) => {
    const body = route.request().postDataJSON() as MatchingBody;
    writes.push(body);
    return writes.length === 2
      ? route.fulfill({ status: 500, json: { error: "database_unavailable" } })
      : route.fulfill({ status: 201, json: matchingAnswer(body) });
  });
  await page.goto("/evidence?section=requests");
  const dialog = await reassignAllMatching(page);
  const reads = queries.length;
  await dialog.getByRole("button", { name: "Reassign 64 requests", exact: true }).click();
  // The dialog stays open with its error and how far the run got, and the register reads the changed requests again.
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "30");
  await expect.poll(() => queries.length).toBeGreaterThan(reads);
  await expect(notifications(page).getByText(/reassigned/)).toHaveCount(0);

  // Continuing sends the call that failed again, under its own request ID, and runs to the end.
  await dialog.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes.map((write) => write.matching.count)).toEqual([64, 34, 34, 4]);
  expect(writes[2]!.requestId).toBe(writes[1]!.requestId);
  expect(writes[2]!.matching.after).toEqual({ controlId: "41", id: "30" });
  await expect(notifications(page).getByText("64 requests reassigned")).toBeVisible();
});

test("a bulk action over every matching request that finds another count reads the register again and retries with the new count", async ({ page }) => {
  let awaiting = 64;
  const queries = await mockPagedRegister(page, { awaiting: () => awaiting });
  const writes: MatchingBody[] = [];
  await page.route("**/api/workspace/evidence-requests/due-date", (route) => {
    const body = route.request().postDataJSON() as MatchingBody;
    writes.push(body);
    if (writes.length > 1) return route.fulfill({ status: 201, json: matchingAnswer(body) });
    awaiting = 63;
    return route.fulfill({ status: 409, json: { error: "evidence_requests_changed" } });
  });
  await page.goto("/evidence?section=requests");
  const list = table(page);
  await list.getByRole("checkbox", { name: "Select all rows" }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected requests" });
  await toolbar.getByRole("button", { name: "Select all 64 matching", exact: true }).click();
  await toolbar.getByRole("button", { name: "Change due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change due date" });
  await dialog.getByLabel("New due date (UTC)").fill(utcDay(30));
  await dialog.getByLabel("Reason").fill("The audit moved.");
  const reads = queries.length;
  await dialog.getByRole("button", { name: "Change 64 due dates", exact: true }).click();
  // The dialog stays open with its error (the date field keeps an empty live region of its own), and the register is
  // read again.
  await expect(dialog.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect.poll(() => queries.length).toBeGreaterThan(reads);
  // The retry names and sends the count the register reads now.
  await dialog.getByRole("button", { name: "Change 63 due dates", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes.map((write) => write.matching.count)).toEqual([64, 63, 33, 3]);
  expect(writes[1]!.requestId).not.toBe(writes[0]!.requestId);
});

test("a bulk action whose first answer never arrives reads the register again, and trying again sends the same call", async ({ page }) => {
  const queries = await mockPagedRegister(page);
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  const writes: MatchingBody[] = [];
  await page.route("**/api/workspace/evidence-requests/reassign", (route) => {
    const body = route.request().postDataJSON() as MatchingBody;
    writes.push(body);
    return writes.length === 1 ? route.abort("timedout") : route.fulfill({ status: 201, json: matchingAnswer(body) });
  });
  await page.goto("/evidence?section=requests");
  const dialog = await reassignAllMatching(page);
  const reads = queries.length;
  await dialog.getByRole("button", { name: "Reassign 64 requests", exact: true }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  // The server may have saved the call it never answered: the register is read again.
  await expect.poll(() => queries.length).toBeGreaterThan(reads);
  // Trying again sends the same call under its request ID, which the server answers as it did if it saved it.
  await dialog.getByRole("button", { name: "Reassign 64 requests", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes.map((write) => write.matching.count)).toEqual([64, 64, 34, 4]);
  expect(writes[1]!.requestId).toBe(writes[0]!.requestId);
});

test("a refusal part of the way that sending again cannot clear keeps the count, offers no Continue and starts over", async ({ page }) => {
  let awaiting = 64;
  const queries = await mockPagedRegister(page, { awaiting: () => awaiting });
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  const writes: MatchingBody[] = [];
  await page.route("**/api/workspace/evidence-requests/reassign", (route) => {
    const body = route.request().postDataJSON() as MatchingBody;
    writes.push(body);
    if (writes.length !== 2) return route.fulfill({ status: 201, json: matchingAnswer(body) });
    // The assignee's role changed after the first call.
    awaiting = 34;
    return route.fulfill({ status: 422, json: { error: "evidence_request_assignee_role_not_allowed" } });
  });
  await page.goto("/evidence?section=requests");
  const dialog = await reassignAllMatching(page);
  const reads = queries.length;
  await dialog.getByRole("button", { name: "Reassign 64 requests", exact: true }).click();
  const alert = dialog.getByRole("alert");
  await expect(alert).toContainText("30");
  await expect(alert).toContainText("64");
  await expect(dialog.getByRole("button", { name: "Continue", exact: true })).toHaveCount(0);
  await expect.poll(() => queries.length).toBeGreaterThan(reads);
  // The next try is a new run over the requests that match now, not the rest of the old one.
  await dialog.getByRole("button", { name: "Reassign 34 requests", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes.map((write) => write.matching.count)).toEqual([64, 34, 34, 4]);
  expect(writes[2]!.matching).not.toHaveProperty("after");
  expect(writes[2]!.requestId).not.toBe(writes[1]!.requestId);
});

test("a new due date that today passes part of the way keeps the count and offers no Continue", async ({ page }) => {
  await mockPagedRegister(page);
  const writes: MatchingBody[] = [];
  await page.route("**/api/workspace/evidence-requests/due-date", (route) => {
    const body = route.request().postDataJSON() as MatchingBody;
    writes.push(body);
    return writes.length === 2
      ? route.fulfill({ status: 400, json: { error: "invalid_due_date" } })
      : route.fulfill({ status: 201, json: matchingAnswer(body) });
  });
  await page.goto("/evidence?section=requests");
  await table(page).getByRole("checkbox", { name: "Select all rows" }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected requests" });
  await toolbar.getByRole("button", { name: "Select all 64 matching", exact: true }).click();
  await toolbar.getByRole("button", { name: "Change due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change due date" });
  await dialog.getByLabel("New due date (UTC)").fill(utcDay(30));
  await dialog.getByLabel("Reason").fill("The audit moved.");
  await dialog.getByRole("button", { name: "Change 64 due dates", exact: true }).click();
  // The date field keeps an empty live region of its own.
  const alert = dialog.getByRole("alert").filter({ hasText: /\S/ });
  await expect(alert).toContainText("30");
  await expect(alert).toContainText("64");
  await expect(dialog.getByRole("button", { name: "Continue", exact: true })).toHaveCount(0);
  await expect(dialog.getByLabel("New due date (UTC)")).toBeEnabled();
  expect(writes).toHaveLength(2);
});

test("a new page while a run over every matching request is under way stops the run before its next call", async ({ page }) => {
  await mockPagedRegister(page);
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  const writes: MatchingBody[] = [];
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let answered!: () => void;
  const settled = new Promise<void>((resolve) => { answered = resolve; });
  await page.route("**/api/workspace/evidence-requests/reassign", async (route) => {
    const body = route.request().postDataJSON() as MatchingBody;
    writes.push(body);
    if (writes.length !== 2) return route.fulfill({ status: 201, json: matchingAnswer(body) });
    // The second call is answered only once the person has left its page.
    await held;
    await route.fulfill({ status: 201, json: matchingAnswer(body) }).catch(() => undefined);
    answered();
  });
  let stopped = false;
  page.on("requestfailed", (request) => {
    if (request.url().includes("/api/workspace/evidence-requests/reassign")) stopped = true;
  });
  await page.goto("/evidence?section=requests");
  await page.getByRole("navigation", { name: "Evidence request pages" }).getByRole("link", { name: /next/i }).click();
  await expect(page).toHaveURL(/page=2/);
  const dialog = await reassignAllMatching(page);
  await dialog.getByRole("button", { name: "Reassign 64 requests", exact: true }).click();
  await expect.poll(() => writes.length).toBe(2);
  await page.goBack();
  await expect(page).toHaveURL(/section=requests$/);
  await expect(dialog).toHaveCount(0);
  // The call in flight is abandoned as the page changes, and once the server answers it no later call is sent.
  await expect.poll(() => stopped).toBe(true);
  release();
  await settled;
  await page.waitForTimeout(500);
  expect(writes).toHaveLength(2);
});

test("leaving the register while a bulk action waits for its answer stops the request", async ({ page }) => {
  await mockRegister(page);
  await page.route(/\/api\/documents(\?|$)/, (route) => route.fulfill({ json: { access: operator, documents: [], total: 0, nextBefore: null, limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  // The write never answers, so only the page can end it.
  await page.route("**/api/workspace/evidence-requests/reassign", () => undefined);
  let stopped = false;
  page.on("requestfailed", (request) => {
    if (request.url().includes("/api/workspace/evidence-requests/reassign")) stopped = true;
  });
  await page.goto("/evidence?section=documents");
  await page.getByRole("link", { name: "Requests", exact: true }).click();
  await table(page).getByRole("checkbox", { name: rows[3]!.prompt }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Reassign", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign evidence request" });
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByLabel("Reason").fill("Priya runs the access review this quarter.");
  const write = page.waitForRequest("**/api/workspace/evidence-requests/reassign");
  await dialog.getByRole("button", { name: "Reassign request", exact: true }).click();
  await write;
  await page.goBack();
  await expect(page).toHaveURL(/section=documents/);
  // Stopped as the register closes, well before the request's own time limit.
  await expect.poll(() => stopped).toBe(true);
});

test("the owner filter names people as people, and a malformed link reads the register unfiltered", async ({ page }) => {
  const blank = person("blank-name", " ");
  const queries = await mockRegister(page, () => rows, { owners: [person(operator.memberId, "Dana Lee"), blank] });
  await page.goto("/evidence?section=requests&owner=not%20a%20member!&page=0");
  await expect(table(page).getByRole("row")).toHaveCount(rows.length + 1);
  const sent = queries.at(-1)!;
  expect(sent.get("owner")).toBeNull();
  expect(sent.get("page")).toBeNull();
  await page.getByRole("combobox", { name: "Owner" }).click();
  await expect(page.getByRole("option", { name: UNNAMED_PERSON_LABEL, exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: blank.id })).toHaveCount(0);
});

test("searches for a request, opens it in place over the list, and reassigns it from its row", async ({ page }) => {
  const jonas = person("jonas-weber", "Jonas Weber");
  const accessRow = row("11", {
    controlId: "41",
    controlTitle: "Access reviews",
    prompt: "Export Okta production admin roster",
    dueOn: "2026-12-10",
    requirements: [
      { packId: "7", framework: "SOC 2 Security (Common Criteria)", slug: "aicpa-soc2-security", origin: "shipped", identifier: "CC5.2" },
      { packId: "7", framework: "SOC 2 Security (Common Criteria)", slug: "aicpa-soc2-security", origin: "shipped", identifier: "CC8.1" },
    ],
  });
  let backupRow = row("12", {
    controlId: "42",
    controlTitle: "Database backups",
    prompt: "Attach backup restore timing worksheet",
    dueOn: "2026-12-12",
    state: "stale",
    requirements: [
      { packId: "7", framework: "SOC 2 Security (Common Criteria)", slug: "aicpa-soc2-security", origin: "shipped", identifier: "A1.2" },
      { packId: "7", framework: "SOC 2 Security (Common Criteria)", slug: "aicpa-soc2-security", origin: "shipped", identifier: "A1.3" },
      { packId: "9", framework: "ISO/IEC 27001:2022", slug: "iso-iec-27001", origin: "shipped", identifier: "A.8.13" },
    ],
  });
  const queries = await mockRegister(page, () => [accessRow, backupRow]);
  await page.route("**/api/controls/42/evidence-requests/12", (route) => route.fulfill({
    json: {
      access: operator,
      request: {
        id: backupRow.id,
        controlId: backupRow.controlId,
        controlRevision: backupRow.controlRevision,
        controlTitle: backupRow.controlTitle,
        prompt: backupRow.prompt,
        assigneeMemberId: backupRow.assigneeMemberId,
        assigneeActive: backupRow.assigneeActive,
        assignee: backupRow.assignee,
        dueOn: backupRow.dueOn,
        requestedAt: "2026-12-01T08:30:00Z",
        requestedByMemberId: operator.memberId,
        requestedBy: person(operator.memberId, "Dana Lee"),
        status: "open",
        overdue: false,
        submission: null,
      },
    },
  }));
  await page.route("**/api/workspace/members?*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    return route.fulfill({
      json: memberPage(
        operator,
        role === "participant" ? [[jonas.id, jonas.displayName]] : [[priya.id, priya.displayName]],
      ),
    });
  });
  const writes: Schemas["BulkReassign"][] = [];
  await page.route("**/api/workspace/evidence-requests/reassign", (route) => {
    const body = route.request().postDataJSON() as Schemas["BulkReassign"];
    writes.push(body);
    backupRow = { ...backupRow, assigneeMemberId: jonas.id, assignee: jonas };
    return route.fulfill({ status: 201, json: { access: operator, updated: body.requests, skipped: [] } });
  });

  await page.goto("/evidence?section=requests");
  const list = table(page);
  await expect(list.getByRole("row")).toHaveCount(3);
  await expect(list.getByRole("row", { name: new RegExp(accessRow.prompt) }))
    .toContainText("CC5.2, CC8.1");
  // Past the second code the row says how many more; the peek lists every code under its framework.
  await expect(list.getByRole("row", { name: new RegExp(backupRow.prompt) })).toContainText("A1.2, A1.3 +1");

  await page.getByRole("searchbox", { name: "Search requests" }).fill("backup restore");
  await expect.poll(() => queries.at(-1)?.get("q")).toBe("backup restore");
  await expect(list.getByRole("row")).toHaveCount(2);
  await expect(list.getByRole("link", { name: backupRow.prompt, exact: true })).toBeVisible();

  await list.getByRole("link", { name: backupRow.prompt, exact: true }).click();
  const peek = page.getByRole("dialog", { name: backupRow.prompt, exact: true });
  await expect(peek).toBeVisible();
  await expect(page).toHaveURL(/\/evidence\?.*section=requests.*peek=request%3A42%3A12/);
  await expect(peek).toContainText("SOC 2 A1.2, A1.3");
  await expect(peek).toContainText("ISO/IEC 27001:2022 A.8.13");
  await expect(page.getByRole("link", { name: "Requests", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(list).toBeVisible();
  await peek.getByRole("button", { name: "Close", exact: true }).click();
  await expect(peek).toHaveCount(0);

  // Reassign directly from the row menu without selecting any checkbox, picking a participant without a role radio.
  await list.getByRole("button", { name: `More actions for ${backupRow.prompt}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Reassign", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign evidence request", exact: true });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("radiogroup", { name: "Ask" })).toHaveCount(0);
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Jonas Weber/ }).click();
  await dialog.getByLabel("Reason").fill("Jonas owns backup verification.");
  await dialog.getByRole("button", { name: "Reassign request", exact: true }).click();

  await expect(dialog).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    assigneeMemberId: jonas.id,
    reason: "Jonas owns backup verification.",
    requests: [{ controlId: "42", id: "12" }],
  });
  await expect(list.getByRole("row", { name: new RegExp(backupRow.prompt) })).toContainText(jonas.displayName);
});

test("creates a request directly from Evidence › Requests and filters operator assignees by contribution:assigned_work", async ({ page }) => {
  const jonas = person("jonas-weber", "Jonas Weber");
  const adminOnly = person("admin-only", "Alex AdminOnly");
  const existing = row("11", {
    controlId: "41",
    controlTitle: "Access reviews",
    prompt: "Export Okta production admin roster",
    dueOn: "2026-12-10",
  });
  let currentRows = [existing];
  let createdDetail: Record<string, unknown> | undefined;
  await mockRegister(page, () => currentRows);
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      controls: [{
        id: "41",
        title: "Access reviews",
        objective: "Review admin access quarterly.",
        scope: "Production",
        ownerMemberId: operator.memberId,
        ownerActive: true,
        applicability: "applicable",
        applicabilityRationale: null,
        nextReviewOn: "2027-06-01",
        createdByMemberId: operator.memberId,
        createdAt: "2026-12-01T00:00:00Z",
        revision: 2,
        revisedByMemberId: operator.memberId,
        revisedAt: "2026-12-01T00:00:00Z",
      }],
      nextBefore: null,
      hasMore: false,
      owners: [],
    },
  }));
  const memberQueries: Array<{ role: string | null; capability: string | null; reach: string | null }> = [];
  await page.route("**/api/workspace/members?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    const role = params.get("role");
    const capability = params.get("capability");
    const reach = params.get("reach");
    memberQueries.push({ role, capability, reach });
    if (role === "participant") {
      return route.fulfill({ json: memberPage(operator, [[jonas.id, jonas.displayName]]) });
    }
    // Simulate server filtering: only return contribution:assigned_work operators when filtered.
    const people: Array<[string, string]> = capability === "contribution" && reach === "assigned_work"
      ? [[priya.id, priya.displayName]]
      : [[priya.id, priya.displayName], [adminOnly.id, adminOnly.displayName]];
    return route.fulfill({ json: memberPage(operator, people) });
  });
  const createdPayloads: Array<Record<string, unknown>> = [];
  await page.route("**/api/controls/41/evidence-requests", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    createdPayloads.push(body);
    const createdRow = row("55", {
      controlId: "41",
      controlRevision: 2,
      controlTitle: "Access reviews",
      prompt: String(body.prompt),
      assigneeMemberId: String(body.assigneeMemberId),
      assignee: jonas,
      dueOn: String(body.dueOn),
    });
    currentRows = [existing, createdRow];
    createdDetail = {
      id: "55",
      controlId: "41",
      controlRevision: 2,
      controlTitle: "Access reviews",
      prompt: String(body.prompt),
      assigneeMemberId: jonas.id,
      assigneeActive: true,
      assignee: jonas,
      dueOn: String(body.dueOn),
      requestedAt: "2026-12-12T10:00:00Z",
      requestedByMemberId: operator.memberId,
      requestedBy: person(operator.memberId, "Dana Lee"),
      status: "open",
      overdue: false,
      submission: null,
    };
    return route.fulfill({ status: 201, json: { access: operator, request: createdDetail } });
  });
  await page.route("**/api/controls/41/evidence-requests/55", (route) =>
    route.fulfill({ json: { access: operator, request: createdDetail } }));

  await page.goto("/evidence?section=requests");
  await page.locator("header").getByRole("button", { name: "Request evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Request evidence", exact: true });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("combobox", { name: /^Control\b/ }).click();
  await page.getByRole("option", { name: /^Access reviews/ }).click();
  await drawer.getByRole("combobox", { name: /^Assignee\b/ }).click();
  await expect(page.getByRole("option", { name: /^Priya Shah/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Jonas Weber/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Alex AdminOnly/ })).toHaveCount(0);
  await page.getByRole("option", { name: /^Jonas Weber/ }).click();
  await drawer.getByLabel("Evidence requested").fill("Provide Q4 production access attestation.");
  await drawer.getByLabel("Due date (UTC)").fill("2027-01-31");
  await drawer.getByRole("button", { name: "Send request", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  expect(createdPayloads).toHaveLength(1);
  expect(createdPayloads[0]).toMatchObject({
    expectedRevision: 2,
    assigneeMemberId: jonas.id,
    prompt: "Provide Q4 production access attestation.",
    dueOn: "2027-01-31",
  });
  expect(memberQueries).toContainEqual({ role: "operator", capability: "contribution", reach: "assigned_work" });
  expect(memberQueries).toContainEqual({ role: "participant", capability: null, reach: null });
  await expect(page.getByRole("dialog", { name: "Provide Q4 production access attestation.", exact: true })).toBeVisible();
  await expect(table(page).getByRole("row")).toHaveCount(3);
});

test("bulk toolbar mutations refresh an open request peek, and peek and row MoreMenus change due date", async ({ page }) => {
  const jonas = person("jonas-weber", "Jonas Weber");
  const dana = person(operator.memberId, "Dana Lee");
  let backupRow = row("12", {
    controlId: "42",
    controlTitle: "Database backups",
    prompt: "Attach backup restore timing worksheet",
    assigneeMemberId: priya.id,
    assignee: priya,
    dueOn: "2026-12-12",
    state: "stale",
  });
  let reassignments: Array<Record<string, unknown>> = [];
  let dueDateChanges: Array<Record<string, unknown>> = [];
  await mockRegister(page, () => [backupRow]);
  await page.route("**/api/controls/42/evidence-requests/12", (route) => route.fulfill({
    json: {
      access: operator,
      request: {
        id: backupRow.id,
        controlId: backupRow.controlId,
        controlRevision: backupRow.controlRevision,
        controlTitle: backupRow.controlTitle,
        prompt: backupRow.prompt,
        assigneeMemberId: backupRow.assigneeMemberId,
        assigneeActive: backupRow.assigneeActive,
        assignee: backupRow.assignee,
        dueOn: backupRow.dueOn,
        requestedAt: "2026-12-01T08:30:00Z",
        requestedByMemberId: operator.memberId,
        requestedBy: dana,
        status: "open",
        overdue: false,
        submission: null,
        reassignments,
        dueDateChanges,
      },
    },
  }));
  await page.route("**/api/workspace/members?*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    return route.fulfill({
      json: memberPage(
        operator,
        role === "participant" ? [[jonas.id, jonas.displayName]] : [[priya.id, priya.displayName]],
      ),
    });
  });
  const dueWrites: Schemas["BulkDueDate"][] = [];
  await page.route("**/api/workspace/evidence-requests/due-date", (route) => {
    const body = route.request().postDataJSON() as Schemas["BulkDueDate"];
    dueWrites.push(body);
    const previousDue = backupRow.dueOn;
    backupRow = { ...backupRow, dueOn: body.dueOn };
    dueDateChanges = [
      ...dueDateChanges,
      {
        fromDueOn: previousDue,
        toDueOn: body.dueOn,
        reason: body.reason,
        changedAt: "2026-12-12T11:00:00Z",
        changedBy: dana,
      },
    ];
    return route.fulfill({ status: 201, json: { access: operator, updated: body.requests, skipped: [] } });
  });
  await page.route("**/api/workspace/evidence-requests/reassign", (route) => {
    const body = route.request().postDataJSON() as Schemas["BulkReassign"];
    const previousAssignee = backupRow.assignee;
    backupRow = { ...backupRow, assigneeMemberId: jonas.id, assignee: jonas };
    reassignments = [
      ...reassignments,
      {
        from: previousAssignee,
        to: jonas,
        reason: body.reason,
        reassignedAt: "2026-12-12T10:30:00Z",
        reassignedBy: dana,
      },
    ];
    return route.fulfill({ status: 201, json: { access: operator, updated: body.requests, skipped: [] } });
  });

  await page.goto("/evidence?section=requests&peek=request%3A42%3A12");
  const list = table(page);
  const peek = page.getByRole("dialog", { name: backupRow.prompt, exact: true });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText(priya.displayName);

  // 1. Reassign from the bulk toolbar while the peek stays open -> open peek refreshes immediately.
  await list.getByRole("checkbox", { name: backupRow.prompt }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Reassign", exact: true }).click();
  const reassignDialog = page.getByRole("dialog", { name: "Reassign evidence request", exact: true });
  await reassignDialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Jonas Weber/ }).click();
  await reassignDialog.getByLabel("Reason").fill("Bulk toolbar reassignment.");
  await reassignDialog.getByRole("button", { name: "Reassign request", exact: true }).click();
  await expect(reassignDialog).toHaveCount(0);
  await expect(peek).toContainText(jonas.displayName);
  await expect(peek).toContainText("Bulk toolbar reassignment.");

  // 2. Change due date from the bulk toolbar while the peek stays open -> open peek refreshes immediately.
  await list.getByRole("checkbox", { name: backupRow.prompt }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Change due date", exact: true }).click();
  const bulkDueDialog = page.getByRole("dialog", { name: "Change due date", exact: true });
  await bulkDueDialog.getByLabel("New due date (UTC)").fill("2027-01-10");
  await bulkDueDialog.getByLabel("Reason").fill("Bulk toolbar extension.");
  await bulkDueDialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(bulkDueDialog).toHaveCount(0);
  await expect(peek).toContainText("10 Jan 2027");
  await expect(peek).toContainText("Bulk toolbar extension.");

  // 3. Change due date from the peek's own MoreMenu.
  await peek.getByRole("button", { name: "More evidence request actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Change due date", exact: true }).click();
  const peekDueDialog = page.getByRole("dialog", { name: "Change due date", exact: true });
  await peekDueDialog.getByLabel("New due date (UTC)").fill("2027-02-14");
  await peekDueDialog.getByLabel("Reason").fill("Peek menu extension.");
  await peekDueDialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(peekDueDialog).toHaveCount(0);
  await expect(peek).toContainText("14 Feb 2027");
  await expect(peek).toContainText("Peek menu extension.");

  // 4. Close peek and change due date from the row's MoreMenu; reopening the peek shows the updated due date.
  await peek.getByRole("button", { name: "Close", exact: true }).click();
  await expect(peek).toHaveCount(0);
  await list.getByRole("button", { name: `More actions for ${backupRow.prompt}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Change due date", exact: true }).click();
  const rowDueDialog = page.getByRole("dialog", { name: "Change due date", exact: true });
  await rowDueDialog.getByLabel("New due date (UTC)").fill("2027-02-28");
  await rowDueDialog.getByLabel("Reason").fill("Row menu extension.");
  await rowDueDialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(rowDueDialog).toHaveCount(0);
  await list.getByRole("link", { name: backupRow.prompt, exact: true }).click();
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("28 Feb 2027");
  await expect(peek).toContainText("Row menu extension.");
  expect(dueWrites.map((write) => write.dueOn)).toEqual(["2027-01-10", "2027-02-14", "2027-02-28"]);
});

test("an empty register keeps Request evidence once in the header and opens the create drawer from it", async ({ page }) => {
  await mockRegister(page, () => []);
  await page.goto("/evidence?section=requests");
  const requestEvidence = page.getByRole("button", { name: "Request evidence", exact: true });
  // The empty state must not add a second Request evidence beside the header's.
  await expect(requestEvidence).toHaveCount(1);
  await requestEvidence.click();
  await expect(page.getByRole("dialog", { name: "Request evidence", exact: true })).toBeVisible();
});
