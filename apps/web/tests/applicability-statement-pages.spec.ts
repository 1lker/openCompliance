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

test("register rows link to the peek on desktop and straight to the statement page below 640 px", { tag: "@narrow" }, async ({ page }) => {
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

test("opens Export statement options in a dialog, keeps the dialog on failure with Retry, and downloads verified bytes", { tag: "@webkit" }, async ({ page }) => {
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
  await expect(page.getByRole("main").getByRole("alert").locator("time")).toHaveCount(1);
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

test("keeps paging and export verification working when opening a peek-cached statement whose refresh fails", async ({ page }) => {
  await mockSession(page);
  const largeHeader: Header = { ...statement48, entryCount: 31 };
  const page1Entries: Entry[] = Array.from({ length: 30 }, (_, index) => ({
    ...entries48[0]!,
    controlId: String(31 - index),
    controlTitle: `Pinned control ${31 - index}`,
  }));
  const page2Entries: Entry[] = [{ ...entries48[1]!, controlId: "1", controlTitle: "Final pinned control 1" }];
  const allEntries: Entry[] = [...page1Entries, ...page2Entries];
  const { createdBy: _author, ...exportedStatement } = largeHeader;
  const expectedName = `applicability-statement-${largeHeader.id}.json`;
  const attachment = { "content-type": "application/json", "content-disposition": `attachment; filename=${expectedName}` };
  const tamperedPayload = `${JSON.stringify({
    formatVersion: 1,
    statement: exportedStatement,
    entries: [{ ...page1Entries[0]!, controlScope: "Tampered scope outside the statement." }, ...allEntries.slice(1)],
  }, null, 2)}\n`;

  let page1Mode: "ok" | "fail" | "hold" = "ok";
  let holdActive = false;
  let holdStarted!: () => void;
  const heldRequestEntered = new Promise<void>((resolve) => { holdStarted = resolve; });
  let releaseHold!: () => void;
  const heldPage1 = new Promise<void>((resolve) => { releaseHold = resolve; });
  let finishHold!: () => void;
  const heldRequestDone = new Promise<void>((resolve) => { finishHold = resolve; });
  let downloads = 0;
  page.on("download", () => { downloads += 1; });

  await page.route(statementsPath, (route) =>
    route.fulfill({ json: { access: operator, statements: [largeHeader], nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "2") {
      return route.fulfill({ json: { access: operator, statement: largeHeader, entries: page2Entries, nextBefore: null } });
    }
    if (page1Mode === "fail") {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    if (page1Mode === "hold") {
      page1Mode = "fail";
      holdActive = true;
      holdStarted();
      try {
        await heldPage1;
        await route.fulfill({ status: 503, json: { error: "unavailable" } });
      } catch {
        // Request was aborted when export verification rejected the scope.
      } finally {
        finishHold();
      }
      return;
    }
    return route.fulfill({ json: { access: operator, statement: largeHeader, entries: page1Entries, nextBefore: "2" } });
  });
  await page.route("**/api/program/applicability-statements/48/export", (route) =>
    route.fulfill({ status: 200, headers: attachment, body: tamperedPayload }));

  await page.goto("/applicability-statements?peek=statement%3A48");
  const peek = page.getByRole("dialog", { name: largeHeader.title });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("Pinned control 31");

  page1Mode = "fail";
  await peek.getByRole("link", { name: "Open full record" }).click();
  await expect(page).toHaveURL("/applicability-statements?statement=48");

  const main = page.getByRole("main");
  const alert = main.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(alert.locator("time")).toHaveCount(1);
  await expect(main.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(alert).not.toContainText("Could not load older statement controls.");
  await expect(alert).toContainText(/refresh/i);

  const controlsTable = page.getByRole("table", { name: "Statement controls" });
  await expect(controlsTable).toContainText("Pinned control 31");
  await expect(main).toContainText("Showing 1–30 of 31 controls");

  await page.getByRole("button", { name: "Go to next page" }).click();
  await expect(controlsTable).toContainText("Final pinned control 1");
  await expect(main).toContainText("Showing 31–31 of 31 controls");
  await expect(page.getByRole("heading", { name: "Applicability statements unavailable" })).toHaveCount(0);

  await page.getByRole("button", { name: "Export statement", exact: true }).click();
  await page.getByRole("dialog", { name: "Export statement" }).getByRole("button", { name: "Download JSON", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Applicability statements unavailable" })).toBeVisible();
  await expect(controlsTable).toHaveCount(0);
  expect(downloads).toBe(0);

  page1Mode = "ok";
  await page.goto("/applicability-statements?peek=statement%3A48");
  await expect(peek).toContainText("Pinned control 31");

  page1Mode = "hold";
  try {
    await peek.getByRole("link", { name: "Open full record" }).click();
    await heldRequestEntered;
    await expect(page).toHaveURL("/applicability-statements?statement=48");
    await expect(controlsTable).toContainText("Pinned control 31");
    await page.getByRole("button", { name: "Export statement", exact: true }).click();
    await page.getByRole("dialog", { name: "Export statement" }).getByRole("button", { name: "Download JSON", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Applicability statements unavailable" })).toBeVisible();
    expect(downloads).toBe(0);
  } finally {
    releaseHold();
    if (holdActive) await heldRequestDone;
  }
});

test("keeps the displayed controls range accurate while another page loads and after page 2 fails", async ({ page }) => {
  await mockSession(page);
  const largeHeader: Header = { ...statement48, entryCount: 31 };
  const page1Entries: Entry[] = Array.from({ length: 30 }, (_, index) => ({
    ...entries48[0]!,
    controlId: String(31 - index),
    controlTitle: `Pinned control ${31 - index}`,
  }));
  const page2Entries: Entry[] = [{ ...entries48[1]!, controlId: "1", controlTitle: "Final pinned control 1" }];

  let page1Mode: "ok" | "hold-then-ok" = "ok";
  let page1HoldActive = false;
  let page1HoldStarted!: () => void;
  const page1HoldEntered = new Promise<void>((resolve) => { page1HoldStarted = resolve; });
  let releasePage1!: () => void;
  const page1Held = new Promise<void>((resolve) => { releasePage1 = resolve; });
  let finishPage1!: () => void;
  const page1Done = new Promise<void>((resolve) => { finishPage1 = resolve; });

  let page2Mode: "hold-then-fail" | "fail" | "ok" = "hold-then-fail";
  let page2HoldActive = false;
  let page2HoldStarted!: () => void;
  const page2HoldEntered = new Promise<void>((resolve) => { page2HoldStarted = resolve; });
  let releasePage2!: () => void;
  const page2Held = new Promise<void>((resolve) => { releasePage2 = resolve; });
  let finishPage2!: () => void;
  const page2Done = new Promise<void>((resolve) => { finishPage2 = resolve; });

  await page.route(statementsPath, (route) =>
    route.fulfill({ json: { access: operator, statements: [largeHeader], nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "2") {
      if (page2Mode === "hold-then-fail") {
        page2Mode = "fail";
        page2HoldActive = true;
        page2HoldStarted();
        try {
          await page2Held;
          await route.fulfill({ status: 503, json: { error: "unavailable" } });
        } catch {
          // Request ended before fulfillment.
        } finally {
          finishPage2();
        }
        return;
      }
      if (page2Mode === "fail") {
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      }
      return route.fulfill({ json: { access: operator, statement: largeHeader, entries: page2Entries, nextBefore: null } });
    }
    if (page1Mode === "hold-then-ok") {
      page1Mode = "ok";
      page1HoldActive = true;
      page1HoldStarted();
      try {
        await page1Held;
        await route.fulfill({ json: { access: operator, statement: largeHeader, entries: page1Entries, nextBefore: "2" } });
      } catch {
        // Request ended before fulfillment.
      } finally {
        finishPage1();
      }
      return;
    }
    return route.fulfill({ json: { access: operator, statement: largeHeader, entries: page1Entries, nextBefore: "2" } });
  });

  await page.goto("/applicability-statements?statement=48");
  const main = page.getByRole("main");
  const controlsTable = page.getByRole("table", { name: "Statement controls" });
  await expect(controlsTable).toContainText("Pinned control 31");
  await expect(main).toContainText("Showing 1–30 of 31 controls");

  try {
    await page.getByRole("button", { name: "Go to next page" }).click();
    await page2HoldEntered;
    await expect(controlsTable).toContainText("Pinned control 31");
    await expect(main).toContainText("Showing 1–30 of 31 controls");
    await expect(main).not.toContainText("Showing 31–60 of 31 controls");
  } finally {
    releasePage2();
    if (page2HoldActive) await page2Done;
  }

  await expect(main.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(controlsTable).toContainText("Pinned control 31");
  await expect(main).toContainText("Showing 1–30 of 31 controls");
  await expect(main).not.toContainText("Showing 31–60 of 31 controls");

  page2Mode = "ok";
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(controlsTable).toContainText("Final pinned control 1");
  await expect(main).toContainText("Showing 31–31 of 31 controls");
  await expect(page.getByRole("button", { name: "Go to next page" })).toBeDisabled();

  page1Mode = "hold-then-ok";
  try {
    await page.getByRole("button", { name: "Go to previous page" }).click();
    await page1HoldEntered;
    await expect(controlsTable).toContainText("Pinned control 31");
    await expect(main).toContainText("Showing 1–30 of 31 controls");
    await expect(main).not.toContainText("Showing 1–1 of 31 controls");
  } finally {
    releasePage1();
    if (page1HoldActive) await page1Done;
  }

  await expect(controlsTable).toContainText("Pinned control 31");
  await expect(main).toContainText("Showing 1–30 of 31 controls");
});

test("opening a statement record route directly requests only the statement detail and never the statements list", async ({ page }) => {
  await mockSession(page);
  let allowList = false;
  let listReads = 0;
  let detailReads = 0;

  await page.route(statementsPath, (route) => {
    listReads += 1;
    if (!allowList) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, statements: [statement48], nextBefore: null } });
  });
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) => {
    detailReads += 1;
    return route.fulfill({ json: { access: operator, statement: statement48, entries: entries48, nextBefore: null } });
  });

  await page.goto("/applicability-statements?statement=48");
  await expect(page.getByRole("heading", { name: statement48.title, level: 1 })).toBeVisible();
  const controls = page.getByRole("table", { name: "Statement controls" });
  await expect(controls).toContainText("Production change approval");
  await expect(controls).toContainText("Legacy archive review");
  expect(detailReads).toBeGreaterThanOrEqual(1);
  expect(listReads).toBe(0);

  allowList = true;
  await page.getByRole("navigation", { name: "Statement navigation" })
    .getByRole("link", { name: "Statement of Applicability" })
    .click();
  const listTable = page.getByRole("table", { name: "Applicability statements" });
  await expect(listTable).toBeVisible();
  await expect(listTable).toContainText(statement48.title);
  expect(listReads).toBeGreaterThanOrEqual(1);
});

test("keeps pinned control scope visible alongside rationale in narrow statement rows below 640 px", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await mockSession(page);
  const entryWithoutRationale: Entry = {
    controlId: "91",
    controlRevision: 1,
    controlTitle: "Build pipeline isolation",
    controlScope: "Build pipeline runners.",
    applicability: "applicable",
    controlApplicabilityRationale: null,
    rationale: null,
    implementationStatus: null,
  };
  const narrowStatement: Header = { ...statement48, entryCount: 3 };
  const narrowEntries: Entry[] = [...entries48, entryWithoutRationale];

  await page.route(statementsPath, (route) =>
    route.fulfill({ json: { access: operator, statements: [narrowStatement], nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statement: narrowStatement, entries: narrowEntries, nextBefore: null } }));

  await page.goto("/applicability-statements?statement=48");
  const controls = page.getByRole("table", { name: "Statement controls" });
  await expect(controls).toBeVisible();
  await expect(controls.getByRole("columnheader")).toHaveCount(1);

  await expect(controls).toContainText(entries48[0]!.controlScope);
  await expect(controls).toContainText(entries48[0]!.rationale!);
  await expect(controls).toContainText(entries48[1]!.controlScope);
  await expect(controls).toContainText(entries48[1]!.rationale!);
  await expect(controls).toContainText(entries48[1]!.controlApplicabilityRationale!);
  await expect(controls).toContainText(entryWithoutRationale.controlScope);
  await expect(controls).toContainText("Not recorded");
});

test("StatementPeek shows a refresh notice with load time instead of a load failure when a refetch fails over loaded controls", async ({ page }) => {
  await mockSession(page);
  let failDetail = false;
  await page.route(statementsPath, (route) =>
    route.fulfill({ json: { access: operator, statements: [statement48], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) =>
    failDetail
      ? route.fulfill({ status: 500, json: { error: "internal_error" } })
      : route.fulfill({ json: { access: operator, statement: statement48, entries: entries48, nextBefore: null } }),
  );

  await page.goto("/applicability-statements?peek=statement%3A48");
  const peek = page.getByRole("dialog", { name: statement48.title });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("Production change approval");
  await expect(peek.getByRole("link", { name: "Open full record" })).toBeVisible();

  failDetail = true;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/program/applicability-statements/48") && res.status() === 500),
    page.evaluate(() => window.dispatchEvent(new Event("visibilitychange"))),
  ]);

  const refreshNotice = peek.getByRole("status").filter({ has: page.locator("time") });
  await expect(refreshNotice).toBeVisible();
  await expect(refreshNotice.locator("time")).toHaveCount(1);
  const refreshRetry = peek.getByRole("button", { name: "Retry", exact: true });
  await expect(refreshRetry).toBeVisible();
  await expect(peek.getByRole("alert")).toHaveCount(0);
  await expect(peek).toContainText("Production change approval");
  await expect(peek.getByRole("link", { name: "Open full record" })).toBeVisible();

  failDetail = false;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/program/applicability-statements/48") && res.status() === 200),
    refreshRetry.click(),
  ]);
  await expect(refreshNotice).toHaveCount(0);
  await expect(peek).toContainText("Production change approval");
});
