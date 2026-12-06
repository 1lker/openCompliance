import { expect, test, type Page } from "@playwright/test";
import { readFile } from "node:fs/promises";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type Header = components["schemas"]["StatementHeader"];
type Entry = components["schemas"]["StatementEntry"];

const operator = { workspaceId: "statement-pages-fixture", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const timestamp = "2026-12-03T11:12:13.123456Z";
const statementsPath = /\/api\/program\/applicability-statements(?:\?|$)/;

const statement48: Header = {
  id: "48",
  title: "SOC 2 applicability statement",
  entryCount: 2,
  createdAt: timestamp,
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
};

const statement47: Header = {
  ...statement48,
  id: "47",
  title: "ISO 27001 applicability statement",
  entryCount: 1,
};

const entries48: Entry[] = [
  {
    controlId: "93",
    controlRevision: 2,
    controlTitle: "Production change approval",
    controlScope: "Repositories that deploy to production.",
    applicability: "applicable",
    controlApplicabilityRationale: null,
    rationale: "Every production deployment requires peer review.",
    implementationStatus: "implemented",
  },
  {
    controlId: "92",
    controlRevision: 1,
    controlTitle: "Legacy archive review",
    controlScope: "Decommissioned archive host.",
    applicability: "excluded",
    controlApplicabilityRationale: "Archive host is retired.",
    rationale: "Outside the 2026 operating scope.",
    implementationStatus: "not_implemented",
  },
];

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined = () => operator) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

test("register rows link to the peek on desktop and straight to the statement page below 640 px", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  await page.route(statementsPath, (route) =>
    route.fulfill({ json: { access: operator, statements: [statement48, statement47], nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statement: statement48, entries: entries48, nextBefore: null } }));

  await page.goto("/applicability-statements");
  const table = page.getByRole("table", { name: "Applicability statements" });
  await expect(table).toBeVisible();
  const rowLink = table.getByRole("link", { name: statement48.title, exact: true });
  await expect(rowLink).toBeVisible();
  const href = await rowLink.getAttribute("href");
  expect(href).not.toBeNull();
  const target = new URL(href!, "http://localhost");
  expect(target.pathname).toBe("/applicability-statements");

  const narrow = (page.viewportSize()?.width ?? 1440) < 640;
  if (narrow) {
    expect(target.searchParams.get("statement")).toBe("48");
    await rowLink.click();
    await expect(page).toHaveURL(/\/applicability-statements\?statement=48$/);
    await expect(page.getByRole("heading", { name: statement48.title, level: 1 })).toBeVisible();
    return;
  }

  expect(target.searchParams.get("peek")).toBe("statement:48");
  await rowLink.click();
  await expect.poll(() => new URL(page.url()).searchParams.get("peek")).toBe("statement:48");
  await expect(rowLink).toHaveAttribute("aria-current", "true");
  await expect(table).toBeVisible();

  const peek = page.getByRole("dialog", { name: statement48.title });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("Priya Shah");
  const fullRecord = peek.getByRole("link", { name: "Open full record" });
  await expect(fullRecord).toHaveAttribute("href", "/applicability-statements?statement=48");

  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  await expect.poll(() => new URL(page.url()).searchParams.get("peek")).toBeNull();
  await expect(table).toBeVisible();

  await rowLink.click();
  await expect(peek).toBeVisible();
  await page.goBack();
  await expect(peek).toBeHidden();
  await expect(table).toBeVisible();
});

test("opens a dedicated statement page from the peek with Export statement in the header, one facts strip, and a compact controls table without ID chips", async ({ page }) => {
  await mockSession(page);
  await page.route(statementsPath, (route) =>
    route.fulfill({ json: { access: operator, statements: [statement48], nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statement: statement48, entries: entries48, nextBefore: null } }));

  await page.goto("/applicability-statements?peek=statement%3A48");
  const peek = page.getByRole("dialog", { name: statement48.title });
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record" }).click();

  await expect(page).toHaveURL("/applicability-statements?statement=48");
  const nav = page.getByRole("navigation", { name: "Statement navigation" });
  await expect(nav.getByRole("link", { name: "Statement of Applicability" })).toHaveAttribute("href", "/applicability-statements");

  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  const header = page.locator("header").filter({ has: page.getByRole("heading", { name: statement48.title, level: 1 }) });
  await expect(header).toBeVisible();
  await expect(header.getByRole("button", { name: "Export statement", exact: true })).toBeVisible();

  const factsLists = page.getByRole("main").locator("dl");
  await expect(factsLists).toHaveCount(1);
  await expect(factsLists).toContainText("Priya Shah");
  await expect(factsLists).toContainText("2 controls");

  const controls = page.getByRole("table", { name: "Statement controls" });
  await expect(controls).toBeVisible();
  await expect(controls).toContainText("Production change approval");
  await expect(controls).toContainText("Legacy archive review");
  await expect(controls).toContainText("Implemented");
  await expect(controls).toContainText("Not implemented");
  await expect(controls).toContainText("Excluded");
  await expect(controls).toContainText("Outside the 2026 operating scope.");
  await expect(controls.locator("code")).toHaveCount(0);
  await expect(controls).not.toContainText("Control 93");
  await expect(controls).not.toContainText("Control 92");

  await page.goBack();
  await expect.poll(() => new URL(page.url()).searchParams.get("peek")).toBe("statement:48");
  await expect(page.getByRole("dialog", { name: statement48.title })).toBeVisible();
});

test("opens Export statement options in a dialog, keeps the dialog on failure with Retry, and downloads verified bytes", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  const { createdBy: _author, ...exportedStatement } = statement48;
  const expectedName = `applicability-statement-${statement48.id}.json`;
  const payload = `${JSON.stringify({ formatVersion: 1, statement: exportedStatement, entries: entries48 }, null, 2)}\n`;
  const attachment = { "content-type": "application/json", "content-disposition": `attachment; filename=${expectedName}` };
  const requests: unknown[] = [];

  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statement: statement48, entries: entries48, nextBefore: null } }));
  await page.route("**/api/program/applicability-statements/48/export", (route) => {
    requests.push(route.request().postDataJSON());
    return requests.length === 1
      ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ status: 200, headers: attachment, body: payload });
  });

  await page.goto("/applicability-statements?statement=48");
  const header = page.locator("header").filter({ has: page.getByRole("heading", { name: statement48.title, level: 1 }) });
  const exportButton = header.getByRole("button", { name: "Export statement", exact: true });
  await expect(exportButton).toBeVisible();
  await exportButton.focus();
  await exportButton.press("Enter");

  const dialog = page.getByRole("dialog", { name: "Export statement" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(expectedName);
  expect(requests).toHaveLength(0);

  await dialog.getByRole("button", { name: "Download JSON", exact: true }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Retry", exact: true })).toBeVisible();

  const nextDownload = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Retry", exact: true }).click();
  const download = await nextDownload;
  expect(download.suggestedFilename()).toBe(expectedName);
  expect(await readFile(await download.path(), "utf8")).toBe(payload);
  await expect(notifications(page).getByText("Download started.")).toBeVisible();
  await expect(dialog.getByRole("link", { name: new RegExp(expectedName) })).toBeVisible();

  await dialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(exportButton).toBeFocused();
  expect(requests).toEqual([
    { workspaceId: operator.workspaceId, memberId: operator.memberId },
    { workspaceId: operator.workspaceId, memberId: operator.memberId },
  ]);
});

test("pages statements and statement controls with Pagination, keeps rows on Retry, and shows not found for a missing statement", async ({ page }) => {
  await mockSession(page);
  let failListPage2 = true;
  await page.route(statementsPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "48") {
      if (failListPage2) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      return route.fulfill({ json: { access: operator, statements: [statement47], nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, statements: [statement48], nextBefore: "48" } });
  });

  await page.goto("/applicability-statements");
  const listTable = page.getByRole("table", { name: "Applicability statements" });
  await expect(listTable).toContainText(statement48.title);
  await page.getByRole("button", { name: "Go to next page" }).click();
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(listTable).toContainText(statement48.title);

  failListPage2 = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(listTable).toContainText(statement47.title);
  await page.getByRole("button", { name: "Go to previous page" }).click();
  await expect(listTable).toContainText(statement48.title);

  const largeHeader: Header = { ...statement48, entryCount: 31 };
  const page1Entries: Entry[] = Array.from({ length: 30 }, (_, index) => ({
    ...entries48[0]!,
    controlId: String(31 - index),
    controlTitle: `Pinned control ${31 - index}`,
  }));
  const page2Entries: Entry[] = [{ ...entries48[1]!, controlId: "1", controlTitle: "Final pinned control 1" }];
  let failControlsPage2 = true;
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "2") {
      if (failControlsPage2) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      return route.fulfill({ json: { access: operator, statement: largeHeader, entries: page2Entries, nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, statement: largeHeader, entries: page1Entries, nextBefore: "2" } });
  });
  await page.route(/\/api\/program\/applicability-statements\/999(?:\?|$)/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/applicability-statements?statement=48");
  const controlsTable = page.getByRole("table", { name: "Statement controls" });
  await expect(controlsTable).toContainText("Pinned control 31");
  await page.getByRole("button", { name: "Go to next page" }).click();
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(controlsTable).toContainText("Pinned control 31");

  failControlsPage2 = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(controlsTable).toContainText("Final pinned control 1");
  await expect(page.getByRole("button", { name: "Go to next page" })).toBeDisabled();

  await page.goto("/applicability-statements?statement=999");
  await expect(page.getByRole("heading", { name: "Statement not found" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Statement of Applicability" }).first()).toHaveAttribute("href", "/applicability-statements");
});

test("names New statement in the empty list and blocks restricted roles from statement record URLs", async ({ page }) => {
  let active: WorkspaceAccess | undefined = operator;
  let apiReads = 0;
  await mockSession(page, () => active);
  await page.route(/\/api\/program\/applicability-statements/, (route) => {
    apiReads += 1;
    return route.fulfill({ json: { access: operator, statements: [], nextBefore: null } });
  });

  await page.goto("/applicability-statements");
  const emptyHeading = page.getByRole("heading", { name: "No applicability statements yet" });
  await expect(emptyHeading).toBeVisible();
  await expect(emptyHeading.locator("..")).toContainText(/New statement/);
  await expect(page.getByRole("table", { name: "Applicability statements" })).toHaveCount(0);
  const operatorReads = apiReads;

  active = undefined;
  await page.goto("/applicability-statements?statement=48");
  await expect(page.getByRole("heading", { name: "Sign in to view applicability statements" })).toBeVisible();
  for (const restricted of [
    { ...operator, role: "reviewer" },
    { ...operator, role: "tester" },
    { ...operator, workspaceId: "demo" },
  ] as const) {
    active = restricted;
    await page.goto("/applicability-statements?statement=48");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  }
  expect(apiReads).toBe(operatorReads);
});
