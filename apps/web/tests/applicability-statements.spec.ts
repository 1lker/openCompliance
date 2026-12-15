import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { mockOperatorWorkspace, operator as northwind } from "./support/headerViews";
import { person } from "./support/people";
import { refusedSave } from "./support/refusedSave";
import { dismissToasts, notifications } from "./support/toast";

type Create = components["schemas"]["CreateApplicabilityStatement"];
type Header = components["schemas"]["StatementHeader"];
type Entry = components["schemas"]["StatementEntry"];
const statementsPath = /\/api\/program\/applicability-statements(?:\?|$)/;
const controlsPath = /\/api\/controls(?:\?|$)/;
const operator = { workspaceId: "statement-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const timestamp = "2026-12-02T10:11:12.123456Z";
const current: Control = {
  id: "93", title: "Current control definition", objective: "Review the current production release.",
  scope: "Production releases", ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable",
  applicabilityRationale: null, nextReviewOn: "2027-02-01", createdAt: timestamp, createdByMemberId: operator.memberId,
  revision: 2, revisedAt: timestamp, revisedByMemberId: operator.memberId,
};
const historical: Control = {
  ...current, revision: 1, title: "Original control definition", scope: `Legacy release scope.\n${"a".repeat(320)}`,
  applicability: "excluded", applicabilityRationale: "The release process did not cover this environment.",
};
const catalogue = [current, ...Array.from({ length: 92 }, (_, index) => ({
  ...current, id: String(92 - index), title: `Control title ${92 - index}`, scope: `Scope ${92 - index}`, revision: 1,
}))];
const header: Header = {
  id: "48", title: "2026 applicability statement", entryCount: 1, createdAt: timestamp, createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
};

function entry(control: Control, authored: Create["entries"][number]): Entry {
  return {
    controlId: control.id, controlRevision: control.revision, controlTitle: control.title, controlScope: control.scope,
    applicability: control.applicability, controlApplicabilityRationale: control.applicabilityRationale ?? null,
    rationale: authored.rationale ?? null, implementationStatus: authored.implementationStatus ?? null,
  };
}

async function sessions(page: Page, session: () => WorkspaceAccess | undefined = () => operator) {
  await page.route("**/api/session", (route) => {
    const access = session();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function openStatementFromList(page: Page, title: string) {
  const table = page.getByRole("table", { name: "Applicability statements" });
  const link = table.getByRole("link", { name: title, exact: true });
  await link.click();
  const peek = page.getByRole("dialog", { name: title });
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record" }).click();
  await expect(page.getByRole("heading", { name: title, level: 1 })).toBeVisible();
}

test("pins an earlier revision and authors its notes while bulk-adding 93 controls with a canonical retry", async ({ page }) => {
  await sessions(page);
  const writes: Create[] = [];
  const catalogCursors: Array<string | null> = [];
  const detailCursors: Array<string | null> = [];
  let saved: Header | undefined;
  let savedEntries: Entry[] = [];
  await page.route(statementsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, statements: saved ? [saved] : [], nextBefore: null } });
    const input: Create = route.request().postDataJSON();
    writes.push(input);
    if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    saved = { ...header, entryCount: input.entries.length };
    savedEntries = [...input.entries].reverse().map((authored) => {
      const control = authored.controlId === historical.id ? historical : catalogue.find(({ id }) => id === authored.controlId)!;
      return entry(control, authored);
    });
    return route.fulfill({ status: 200, json: { access: operator, statement: saved } });
  });
  await page.route(controlsPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    catalogCursors.push(before);
    const after = before === null ? catalogue : catalogue.filter(({ id }) => Number(id) < Number(before));
    const controls = after.slice(0, 30);
    return route.fulfill({ json: { access: operator, controls, nextBefore: after.length > 30 ? controls.at(-1)?.id : null } });
  });
  await page.route("**/api/controls/93/revisions?before=2", (route) =>
    route.fulfill({ json: { access: operator, revisions: [historical], nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    detailCursors.push(before);
    const after = before === null ? savedEntries : savedEntries.filter(({ controlId }) => Number(controlId) < Number(before));
    const entries = after.slice(0, 30);
    return route.fulfill({ json: { access: operator, statement: saved, entries, nextBefore: after.length > 30 ? entries.at(-1)?.controlId : null } });
  });
  await page.goto("/?view=applicability-statements");
  await expect(page.getByRole("button", { name: "New statement" })).toBeVisible();
  expect(catalogCursors).toHaveLength(0);
  await page.getByRole("button", { name: "New statement" }).click();
  const drawer = page.getByRole("dialog", { name: "New statement", exact: true });
  await drawer.getByRole("textbox", { name: /^Title/ }).fill(` ${header.title} `);
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();

  const pickerTable = drawer.getByRole("table");
  await pickerTable.getByRole("checkbox", { name: current.title, exact: true }).check();
  await drawer.getByRole("tab", { name: /^Notes & revisions/ }).click();
  await drawer.getByRole("button", { name: "Choose an earlier revision", exact: true }).click();
  await drawer.getByRole("combobox", { name: /^Revision\b/ }).click();
  await page.getByRole("option", { name: "Revision 1", exact: true }).click();
  await expect(drawer).toContainText(historical.title);
  await expect(drawer.getByText(historical.scope, { exact: true })).toHaveJSProperty("textContent", historical.scope);

  const rationale = "This release remains outside the current statement scope.";
  await drawer.getByRole("textbox", { name: /^Statement rationale/ }).fill(` ${rationale} `);
  await drawer.getByRole("combobox", { name: /^Implementation status/ }).click();
  await page.getByRole("option", { name: "Not implemented", exact: true }).click();

  await drawer.getByRole("tab", { name: "Select controls", exact: true }).click();
  for (const total of [30, 60, 90, 93]) {
    await drawer.getByRole("checkbox", { name: new RegExp(`^Select all ${total} shown$`) }).check();
    await expect(
      drawer.getByLabel("Selected items", { exact: true }).getByRole("status").filter({ hasText: /^\d+ selected$/ }),
    ).toContainText(`${total} selected`);
    if (total < 93) {
      await drawer.getByRole("button", { name: "Load more controls", exact: true }).click();
    }
  }
  expect(writes).toHaveLength(0);
  const save = drawer.getByRole("button", { name: "Save statement", exact: true });
  await save.click();
  await expect(drawer.getByRole("alert").filter({ hasText: "Could not save the statement." })).toBeVisible();
  await drawer.getByRole("button", { name: "Back", exact: true }).click();
  await drawer.getByRole("textbox", { name: /^Title/ }).fill(header.title);
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await save.click();
  await expect(notifications(page).getByText("Statement saved.")).toBeVisible();
  await dismissToasts(page);
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[0]?.entries).toHaveLength(93);
  expect(writes[0]?.entries.find(({ controlId }) => controlId === "93")).toEqual({
    controlId: "93", controlRevision: 1, rationale, implementationStatus: "not_implemented",
  });
  expect(writes[0]?.entries.find(({ controlId }) => controlId === "92")).toEqual({
    controlId: "92", controlRevision: 1, rationale: null, implementationStatus: null,
  });
  expect(catalogCursors).toEqual([null, "64", "34", "4"]);

  await expect(page).toHaveURL("/applicability-statements?statement=48");
  await expect(page.getByRole("heading", { name: header.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("main")).toContainText("Priya Shah");
  const controlsTable = page.getByRole("list", { name: "Statement controls" });
  const historicRow = controlsTable.getByRole("listitem").filter({ hasText: historical.title });
  await expect(historicRow).toContainText(historical.applicabilityRationale!);
  await expect(historicRow).toContainText(rationale);
  await expect(historicRow).toContainText("Not implemented");
  await expect(historicRow).toContainText("Excluded");
  for (const range of ["31–60 of 93", "61–90 of 93", "91–93 of 93"]) {
    await page.getByRole("button", { name: "Go to next page" }).click();
    await expect(page.getByRole("main")).toContainText(`Showing ${range} controls`);
  }
  expect(detailCursors).toEqual([null, "64", "34", "4"]);
});

test("pages statement headers and aborts a previous detail response when another statement opens", async ({ page }) => {
  await sessions(page);
  const earlier = { ...header, id: "47", title: "Earlier statement" };
  const selectedEntry = entry(current, { controlId: current.id, controlRevision: current.revision });
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let finish!: () => void;
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(statementsPath, (route) => {
    const older = new URL(route.request().url()).searchParams.get("before") === "48";
    return route.fulfill({ json: { access: operator, statements: older ? [earlier] : [header], nextBefore: older ? null : "48" } });
  });
  await page.route("**/api/program/applicability-statements/48", async (route) => {
    try {
      await held;
      await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    } catch {
      // Opening the earlier statement can cancel the previous request.
    } finally {
      finish();
    }
  });
  await page.route("**/api/program/applicability-statements/47", (route) => route.fulfill({
    json: { access: operator, statement: earlier, entries: [selectedEntry], nextBefore: null },
  }));
  await page.goto("/?view=applicability-statements");
  const table = page.getByRole("table", { name: "Applicability statements" });
  const requested = page.waitForRequest("**/api/program/applicability-statements/48");
  await table.getByRole("link", { name: header.title, exact: true }).click();
  await requested;
  try {
    const peek = page.getByRole("dialog", { name: header.title });
    await expect(peek).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(peek).toBeHidden();
    await expect(table).toContainText(header.title);
    await page.getByRole("button", { name: "Go to next page" }).click();
    await expect(table).toContainText(earlier.title);
    await expect(table).not.toContainText(header.title);
    await openStatementFromList(page, earlier.title);
    await expect(page.getByRole("list", { name: "Statement controls" })).toContainText(current.title);
  } finally {
    release();
    await settled;
  }
  await expect(page.getByRole("heading", { name: earlier.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("list", { name: "Statement controls" })).toContainText(current.title);
});

test("requires the cumulative statement count at the end and below the total when more pages are reported", async ({ page }) => {
  await sessions(page);
  const larger = { ...header, entryCount: 31 };
  const first = catalogue.slice(0, 30).map((control) => entry(control, { controlId: control.id, controlRevision: control.revision }));
  const last = catalogue.slice(30, 32).map((control) => entry(control, { controlId: control.id, controlRevision: control.revision }));
  let olderPage: "temporary" | "truncated" | "continuation" | "overflow" | "complete" = "temporary";
  await page.route(statementsPath, (route) =>
    route.fulfill({ json: { access: operator, statements: [larger], nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) => {
    if (!new URL(route.request().url()).searchParams.has("before")) {
      return route.fulfill({ json: { access: operator, statement: larger, entries: first, nextBefore: "64" } });
    }
    if (olderPage === "temporary") return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({ json: {
      access: operator, statement: larger,
      entries: olderPage === "truncated" ? [] : olderPage === "overflow" ? last : last.slice(0, 1),
      nextBefore: olderPage === "continuation" ? last[0]!.controlId : null,
    } });
  });
  await page.goto("/?view=applicability-statements");
  const open = () => openStatementFromList(page, header.title);
  const next = () => page.getByRole("button", { name: "Go to next page" }).click();
  const unavailable = page.getByRole("heading", { name: "Applicability statements unavailable" });
  const reopen = async () => {
    await page.getByRole("button", { name: "Recheck access" }).click();
    await expect(page.getByRole("list", { name: "Statement controls" })).toBeVisible();
    await expect(page.getByRole("main")).toContainText("Showing 1–30 of 31 controls");
  };

  await open();
  await expect(page).toHaveTitle(/^2026 applicability statement · /);
  await next();
  await expect(page.getByRole("main").getByRole("alert").filter({ hasText: "Could not load older statement controls" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Statement controls" })).toContainText(current.title);
  olderPage = "truncated";
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(unavailable).toBeVisible();
  await expect(page.getByRole("list", { name: "Statement controls" })).toHaveCount(0);
  await expect(page).not.toHaveTitle(/^2026 applicability statement · /);
  for (const malformed of ["continuation", "overflow"] as const) {
    olderPage = malformed;
    await reopen();
    await next();
    await expect(unavailable).toBeVisible();
    await expect(page.getByRole("list", { name: "Statement controls" })).toHaveCount(0);
  }
  olderPage = "complete";
  await reopen();
  await next();
  await expect(page.getByRole("main")).toContainText("Showing 31–31 of 31 controls");
  await expect(page.getByRole("button", { name: "Go to next page" })).toBeDisabled();
});

test("clears statement details on an unreadable older success and blocks restricted reads", async ({ page }) => {
  let active: WorkspaceAccess | undefined = operator;
  let reads = 0;
  await sessions(page, () => active);
  const larger = { ...header, entryCount: 31 };
  await page.route(statementsPath, (route) => {
    reads += 1;
    return route.fulfill({ json: { access: operator, statements: [larger], nextBefore: null } });
  });
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) => {
    reads += 1;
    return new URL(route.request().url()).searchParams.has("before")
      ? route.fulfill({ status: 200, contentType: "text/html", body: "<p>Unexpected response</p>" })
      : route.fulfill({ json: { access: operator, statement: larger, nextBefore: "64",
        entries: catalogue.slice(0, 30).map((control) => entry(control, { controlId: control.id, controlRevision: control.revision })),
      } });
  });
  await page.goto("/?view=applicability-statements");
  await openStatementFromList(page, header.title);
  await expect(page.getByRole("list", { name: "Statement controls" })).toContainText(current.title);
  await page.getByRole("button", { name: "Go to next page" }).click();
  await expect(page.getByRole("heading", { name: "Applicability statements unavailable" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Statement controls" })).toHaveCount(0);
  const operatorReads = reads;
  active = undefined;
  await page.goto("/?view=applicability-statements");
  await expect(page.getByRole("heading", { name: "Sign in to view the Statement of Applicability" })).toBeVisible();
  for (const restricted of [{ ...operator, role: "reviewer" }, { ...operator, role: "tester" }, { ...operator, workspaceId: "demo" }] as const) {
    active = restricted;
    await page.goto("/?view=applicability-statements");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Statement of Applicability", exact: true })).toHaveCount(0);
  }
  expect(reads).toBe(operatorReads);
});

test("selects, saves, and reads a statement covering more than 250 controls", async ({ page }) => {
  await sessions(page);
  const largeCatalogue: Control[] = Array.from({ length: 255 }, (_, index) => ({
    ...current,
    id: String(255 - index),
    title: `Large control ${255 - index}`,
    scope: `Scope ${255 - index}`,
    revision: 1,
  }));
  const writes: Create[] = [];
  let saved: Header | undefined;
  let savedEntries: Entry[] = [];
  await page.route(statementsPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, statements: saved ? [saved] : [], nextBefore: null } });
    }
    const input: Create = route.request().postDataJSON();
    writes.push(input);
    saved = { ...header, id: "49", title: input.title, entryCount: input.entries.length };
    savedEntries = [...input.entries].reverse().map((authored) => {
      const control = largeCatalogue.find(({ id }) => id === authored.controlId)!;
      return entry(control, authored);
    });
    return route.fulfill({ status: 201, json: { access: operator, statement: saved } });
  });
  await page.route(controlsPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const after = before === null ? largeCatalogue : largeCatalogue.filter(({ id }) => Number(id) < Number(before));
    const controls = after.slice(0, 30);
    return route.fulfill({
      json: { access: operator, controls, nextBefore: after.length > 30 ? controls.at(-1)?.id ?? null : null },
    });
  });
  await page.route(/\/api\/program\/applicability-statements\/49(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const after = before === null ? savedEntries : savedEntries.filter(({ controlId }) => Number(controlId) < Number(before));
    const entries = after.slice(0, 30);
    return route.fulfill({
      json: { access: operator, statement: saved, entries, nextBefore: after.length > 30 ? entries.at(-1)?.controlId ?? null : null },
    });
  });

  await page.goto("/applicability-statements");
  await page.getByRole("button", { name: "New statement", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "New statement", exact: true });
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Full 255-control statement");
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();

  await expect(drawer.getByRole("checkbox", { name: /^Select all 30 shown$/ })).toBeVisible();
  for (const loaded of [60, 90, 120, 150, 180, 210, 240, 255]) {
    await drawer.getByRole("button", { name: "Load more controls", exact: true }).click();
    await expect(drawer.getByRole("checkbox", { name: new RegExp(`^Select all ${loaded} shown$`) })).toBeVisible();
  }
  await drawer.getByRole("checkbox", { name: /^Select all 255 shown$/ }).check();
  await expect(
    drawer.getByLabel("Selected items", { exact: true }).getByRole("status").filter({ hasText: /^\d+ selected$/ }),
  ).toContainText("255 selected");

  await drawer.getByRole("button", { name: "Save statement", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toHaveLength(1);
  expect(writes[0]?.entries).toHaveLength(255);

  await expect(page).toHaveURL("/applicability-statements?statement=49");
  await expect(page.getByRole("heading", { name: "Full 255-control statement", level: 1 })).toBeVisible();
  await expect(page.getByRole("main")).toContainText("255 controls");
  await expect(page.getByRole("main")).toContainText("Showing 1–30 of 255 controls");

  await page.getByRole("navigation", { name: "Statement navigation" })
    .getByRole("link", { name: "Applicability statements" }).click();
  const listTable = page.getByRole("table", { name: "Applicability statements" });
  await expect(listTable).toContainText("Full 255-control statement");
  await expect(listTable).toContainText("255 controls");
});

test("a refused save keeps the New statement drawer with what was typed, and the retry after signing in again saves it", async ({ page }) => {
  await sessions(page);
  const refusal = await refusedSave(page, operator);
  await page.route(statementsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, statements: [], nextBefore: null } });
    return refusal.answer(route, () => route.fulfill({ status: 201, json: { access: operator, statement: { ...header, title: "Refused statement" } } }));
  });
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [current], nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator, statement: { ...header, title: "Refused statement" },
      entries: [entry(current, { controlId: current.id, controlRevision: current.revision })], nextBefore: null,
    },
  }));

  await page.goto("/applicability-statements");
  await page.getByRole("button", { name: "New statement", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "New statement", exact: true });
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Refused statement");
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  const control = drawer.getByRole("table").getByRole("checkbox", { name: current.title, exact: true });
  await control.check();

  await refusal.run({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Save statement", exact: true }).click(),
    expectKept: () => expect(control).toBeChecked(),
  });
  expect(refusal.bodies.at(-1)).toMatchObject({ title: "Refused statement", entries: [{ controlId: current.id }] });
});

test("searches a framework's statements, keeps the search through a reload, and clears a search that matches none", async ({ page }) => {
  const titles = ["SOC 2 applicability statement", "ISO 27001 applicability statement", "Vendor review applicability statement"];
  const statements = titles.map((title, index): Header => ({ ...header, id: String(48 - index), title }));
  await mockOperatorWorkspace(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: northwind,
      packs: [{
        origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security", sourceNote: "",
        licenceNote: "", requirementCount: 1, mappedRequirementCount: 0, active: true,
        activation: { active: true, recordedByMemberId: northwind.memberId, recordedAt: timestamp },
        recorded: { recordedByMemberId: northwind.memberId, recordedAt: timestamp },
      }],
    },
  }));
  await page.route(statementsPath, (route) =>
    route.fulfill({ json: { access: northwind, statements, nextBefore: null } }));

  const table = page.getByRole("table", { name: "Applicability statements" });
  const search = page.getByRole("searchbox", { name: "Search applicability statements" });
  const onlyShown = async (...shown: string[]) => {
    for (const title of titles) {
      await expect(table.getByRole("link", { name: title, exact: true }), title).toHaveCount(shown.includes(title) ? 1 : 0);
    }
  };

  await page.goto("/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017&tab=applicability");
  await onlyShown(...titles);
  await search.fill("ISO");
  await onlyShown(titles[1]!);
  await expect(page).toHaveURL(/[?&]q=ISO(?:&|$)/);

  await page.reload();
  await expect(search).toHaveValue("ISO");
  await onlyShown(titles[1]!);

  await search.fill("no such statement");
  await expect(page.getByRole("heading", { level: 2, name: "No applicability statements match", exact: true })).toBeVisible();
  await expect(table).toHaveCount(0);
  await page.getByRole("button", { name: "Clear search", exact: true }).click();
  await expect(search).toHaveValue("");
  await expect(page).not.toHaveURL(/[?&]q=/);
  await onlyShown(...titles);
});

test("opens a statement peek and its record page from the Frameworks Applicability tab and returns with Back", async ({ page }) => {
  const statement: Header = { ...header, title: "Workspace applicability statement" };
  await mockOperatorWorkspace(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: northwind,
      packs: [{
        origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security", sourceNote: "",
        licenceNote: "", requirementCount: 1, mappedRequirementCount: 0, active: true,
        activation: { active: true, recordedByMemberId: northwind.memberId, recordedAt: timestamp },
        recorded: { recordedByMemberId: northwind.memberId, recordedAt: timestamp },
      }],
    },
  }));
  await page.route(statementsPath, (route) =>
    route.fulfill({ json: { access: northwind, statements: [statement], nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) => route.fulfill({
    json: { access: northwind, statement, entries: [entry(current, { controlId: current.id, controlRevision: current.revision, rationale: "Reviewed each release." })], nextBefore: null },
  }));

  await page.goto("/frameworks?tab=applicability");
  const table = page.getByRole("table", { name: "Applicability statements" });
  await table.getByRole("link", { name: statement.title, exact: true }).click();

  // The row opens the peek on the tab itself: the tab stays selected and no framework is named.
  await expect.poll(() => new URL(page.url()).searchParams.get("peek")).toBe("statement:48");
  const inPeek = new URL(page.url());
  expect(inPeek.pathname).toBe("/frameworks");
  expect(inPeek.searchParams.get("tab")).toBe("applicability");
  expect(inPeek.searchParams.get("pack")).toBeNull();
  const peek = page.getByRole("dialog", { name: statement.title });
  await expect(peek).toBeVisible();

  // The peek links to the statement's record page on the same tab, and Back returns to the open peek.
  await peek.getByRole("link", { name: "Open full record" }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("statement")).toBe("48");
  const onRecord = new URL(page.url());
  expect(onRecord.pathname).toBe("/frameworks");
  expect(onRecord.searchParams.get("tab")).toBe("applicability");
  expect(onRecord.searchParams.get("pack")).toBeNull();
  await expect(page.getByRole("heading", { name: statement.title, level: 1 })).toBeVisible();

  await page.goBack();
  await expect(peek).toBeVisible();
  expect(new URL(page.url()).searchParams.get("peek")).toBe("statement:48");
});
