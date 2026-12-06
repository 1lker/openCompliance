import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Schemas = components["schemas"];
type Row = Schemas["RegisterRequest"];
const operator = { workspaceId: "register-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");
const marco = person("marco-alvarez", "Marco Alvarez", false);

function row(id: string, fields: Partial<Row>): Row {
  return {
    id, controlId: "41", controlRevision: 1, controlTitle: "Access reviews", prompt: `Provide access review export ${id}`,
    assigneeMemberId: operator.memberId, assigneeActive: true, assignee: person(operator.memberId, "Dana Lee"),
    dueOn: "2026-12-20", state: "never_provided", awaitingSubmission: true,
    requirements: [{ packId: "7", framework: "SOC 2", identifier: "CC6.1" }], lastSubmittedAt: null,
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
async function mockRegister(page: Page, list: () => Row[] = () => rows) {
  const queries: URLSearchParams[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/workspace\/evidence-requests(\?|$)/, (route) => {
    const query = new URL(route.request().url()).searchParams;
    queries.push(query);
    const states = query.get("state")?.split(",");
    const owners = query.get("owner")?.split(",");
    const byOwner = list().filter((entry) => !owners
      || owners.includes(entry.assigneeMemberId) || (owners.includes("none") && !entry.assigneeActive));
    const matching = byOwner.filter((entry) => !states || states.includes(entry.state));
    return route.fulfill({ json: {
      access: operator, asOf: "2026-12-06", counts: counts(byOwner), matching: matching.length, requests: matching,
      nextAfter: null, owners: [person(operator.memberId, "Dana Lee"), marco],
      controls: [{ id: "41", title: "Access reviews" }, { id: "42", title: "Backups" }],
      frameworks: [{ id: "7", name: "SOC 2" }],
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
  const byState = page.getByRole("link", { name: /^(Overdue|Stale|Due soon|Never provided|Collected): / });
  await expect(byState).toHaveCount(5);
  const shown = await byState.allTextContents();
  expect(shown.map(Number).reduce((sum, value) => sum + value, 0)).toBe(rows.length);
  await expect(page.getByRole("link", { name: "Overdue: 2 requests", exact: true })).toHaveAttribute("href", /state=overdue/);
  await expect(page.getByRole("link", { name: "Requests", exact: true })).toHaveAttribute("aria-current", "true");

  await page.getByRole("combobox", { name: "State" }).click();
  await page.getByRole("option", { name: "Overdue", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/state=overdue/);
  await page.getByRole("combobox", { name: "Owner" }).click();
  await page.getByRole("option", { name: "No owner", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/owner=none/);
  await expect(table(page).getByRole("row")).toHaveCount(2);
  await expect(table(page).getByRole("link", { name: rows[0]!.prompt, exact: true })).toHaveAttribute(
    "href", `/controls?control=${rows[0]!.controlId}&request=${rows[0]!.id}`);
  const last = queries.at(-1)!;
  expect(last.get("state")).toBe("overdue");
  expect(last.get("owner")).toBe("none");

  // The URL keeps the filters: a reload reads the same list.
  await page.reload();
  await expect(table(page).getByRole("row")).toHaveCount(2);
  expect(queries.at(-1)!.get("owner")).toBe("none");
});

test("reassigns three selected requests in one step, then reads the register again", { tag: "@matrix" }, async ({ page }) => {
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
  const dialog = page.getByRole("dialog", { name: "Reassign evidence request" });
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByLabel("Reason").fill("Priya runs the access review this quarter.");
  const reads = queries.length;
  await dialog.getByRole("button", { name: "Reassign request", exact: true }).click();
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
    return route.fulfill({ status: 201, json: { access: operator, updated: [body.requests[0]],
      skipped: [{ ...body.requests[1]!, reason: "not_open" }] } });
  });
  await page.goto("/evidence?section=requests");
  const list = table(page);
  await list.getByRole("checkbox", { name: rows[1]!.prompt }).check();
  await list.getByRole("checkbox", { name: rows[3]!.prompt }).check();
  await page.getByRole("toolbar", { name: "Selected requests" }).getByRole("button", { name: "Change due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change due date" });
  await dialog.getByRole("button", { name: "Change due date", exact: true }).click();
  expect(writes).toHaveLength(0);
  await dialog.getByLabel("New due date (UTC)").fill("2027-01-15");
  await dialog.getByLabel("Reason").fill("The audit moved.");
  await dialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes[0]).toMatchObject({ dueOn: "2027-01-15", reason: "The audit moved.",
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
  await dialog.getByLabel("New due date (UTC)").fill("2027-01-15");
  await dialog.getByLabel("Reason").fill("The audit moved.");
  await dialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(dialog.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(list.getByRole("checkbox", { name: rows[1]!.prompt })).toBeChecked();
});
