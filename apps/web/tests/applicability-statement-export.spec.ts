import { expect, test, type Page } from "@playwright/test";
import { readFile } from "node:fs/promises";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type Header = components["schemas"]["StatementHeader"];
type Entry = components["schemas"]["StatementEntry"];
const operator = { workspaceId: "export-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const timestamp = "2026-12-03T11:12:13.123456Z";
const statement: Header = {
  id: "48", title: "Operating scope statement", entryCount: 31, createdAt: timestamp, createdByMemberId: "statement-author",
  createdBy: person("statement-author", "Priya Shah"),
};
const second = { ...statement, id: "47", title: "Another saved statement", entryCount: 1 };
const records: Entry[] = Array.from({ length: 31 }, (_, index) => ({
  controlId: String(31 - index), controlRevision: 1, controlTitle: `Recorded control ${31 - index}`,
  controlScope: 'Datacenter "A": Montréal\nServers in scope.', applicability: "applicable", controlApplicabilityRationale: null,
  rationale: null, implementationStatus: null,
}));
records[0]!.frameworkCitations = [{ id: "19", framework: "soc2", edition: "2017", referenceCode: "CC6.1" }];
records[1]!.frameworkCitations = [];
const statementsPath = "**/api/program/applicability-statements";
const exportPath = "**/api/program/applicability-statements/48/export";
const expectedName = `applicability-statement-${statement.id}.json`;
/** The export file keeps its format: the statement names its author by member ID only. */
const { createdBy: _author, ...exportedStatement } = statement;
const json = { formatVersion: 1, statement: exportedStatement, entries: records };
const attachment = { "content-type": "application/json", "content-disposition": `attachment; filename=${expectedName}` };
const bytes = `${JSON.stringify(json, null, 2)}\n`;

async function mockWorkspace(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(statementsPath, (route) => route.fulfill({ json: { access: operator, statements: [statement, second], nextBefore: null } }));
  await page.route("**/api/program/applicability-statements/48", (route) =>
    route.fulfill({ json: { access: operator, statement, entries: records.slice(0, 30), nextBefore: "2" } }));
  await page.route("**/api/program/applicability-statements/47", (route) =>
    route.fulfill({ json: { access: operator, statement: second, entries: [records[0]], nextBefore: null } }));
}

async function openStatementRecord(page: Page, target: Header = statement) {
  const table = page.getByRole("table", { name: "Applicability statements" });
  await table.getByRole("link", { name: target.title, exact: true }).click();
  if ((page.viewportSize()?.width ?? 1440) >= 640) {
    const peek = page.getByRole("dialog", { name: target.title });
    await expect(peek).toBeVisible();
    await peek.getByRole("link", { name: "Open full record" }).click();
  }
  await expect(page.getByRole("heading", { name: target.title, level: 1 })).toBeVisible();
}

test("hands off the original complete statement bytes after the exact scoped request", async ({ page }) => {
  await mockWorkspace(page);
  const bodies: unknown[] = [];
  await page.route(exportPath, (route) => {
    expect(route.request().method()).toBe("POST");
    bodies.push(route.request().postDataJSON());
    return bodies.length === 1
      ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ status: 200, headers: attachment, body: bytes });
  });

  await page.goto("/?view=applicability-statements");
  await expect(page.getByRole("link", { name: statement.title, exact: true })).toBeVisible();
  expect(bodies).toHaveLength(0);
  await openStatementRecord(page);
  const header = page.locator("header").filter({ has: page.getByRole("heading", { name: statement.title, level: 1 }) });
  const exportButton = header.getByRole("button", { name: "Export statement", exact: true });
  await expect(page.getByRole("main")).toContainText("Showing 1–30 of 31 controls");
  await exportButton.focus();
  await exportButton.press("Enter");

  const dialog = page.getByRole("dialog", { name: "Export statement" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(expectedName);
  await dialog.getByRole("button", { name: "Download JSON", exact: true }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("alert").filter({ hasText: "Could not export the statement." })).toBeVisible();
  await expect(page.getByText("Download started.", { exact: true })).toHaveCount(0);

  const nextDownload = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Retry", exact: true }).click();
  const download = await nextDownload;
  expect(download.suggestedFilename()).toBe(expectedName);
  expect(await readFile(await download.path(), "utf8")).toBe(bytes);
  await expect(notifications(page).getByText("Download started.")).toBeVisible();
  await expect(dialog.getByRole("link", { name: new RegExp(expectedName) })).toBeVisible();

  await dialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(exportButton).toBeFocused();
  await expect(page.getByRole("list", { name: "Statement controls" })).toBeVisible();
  expect(bodies).toEqual(Array.from({ length: 2 }, () => ({ workspaceId: operator.workspaceId, memberId: operator.memberId })));
});

test("on a phone, a failed export puts Retry under its message", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await mockWorkspace(page);
  await page.route(exportPath, (route) => route.fulfill({ status: 503, json: { error: "unavailable" } }));
  await page.goto("/?view=applicability-statements");
  await openStatementRecord(page);
  await page.getByRole("button", { name: "Export statement", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Export statement" });
  await dialog.getByRole("button", { name: "Download JSON", exact: true }).click();

  const failure = dialog.getByRole("alert");
  const retry = failure.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  // The message keeps the width of the notice and its one action starts under it, not squeezed in beside it.
  const failureBox = (await failure.boundingBox())!;
  const retryBox = (await retry.boundingBox())!;
  expect(retryBox.x + retryBox.width / 2).toBeLessThan(failureBox.x + failureBox.width / 2);
});

test("refuses a wrong attachment, header, incomplete or altered entries, and hidden duplicate JSON keys", async ({ page }) => {
  await mockWorkspace(page);
  let downloads = 0;
  page.on("download", () => { downloads += 1; });
  const badReplies = [
    { headers: { ...attachment, "content-disposition": "attachment; filename=applicability-statement-47.json" }, body: bytes },
    { headers: attachment, body: JSON.stringify({ ...json, statement: { ...statement, id: second.id } }) },
    { headers: attachment, body: JSON.stringify({ ...json, entries: records.slice(0, 30) }) },
    { headers: attachment, body: JSON.stringify({ ...json, entries: [
      { ...records[0], controlScope: "Unrelated control scope" }, ...records.slice(1),
    ] }) },
    { headers: attachment, body: bytes.replace('"CC6.1"', '"CC6.2"') },
    { headers: attachment, body: bytes.replace('"referenceCode": "CC6.1"', '"referenceCode": "CC6.2", "referenceCode": "CC6.1"') },
    { headers: attachment, body: bytes.replace('"formatVersion": 1', '"formatVersion": 400, "formatVersion": 1') },
  ] as const;
  let attempt = 0;
  await page.route(exportPath, (route) => route.fulfill({ status: 200, ...badReplies[attempt] }));
  await page.goto("/applicability-statements?statement=48");
  for (const [index] of badReplies.entries()) {
    attempt = index;
    await expect(page.getByRole("heading", { name: statement.title, level: 1 })).toBeVisible();
    await page.getByRole("button", { name: "Export statement", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "Export statement" });
    await dialog.getByRole("button", { name: "Download JSON", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Applicability statements unavailable" })).toBeVisible();
    await expect(page.getByRole("list", { name: "Statement controls" })).toHaveCount(0);
    await expect(page.getByText("Download started.", { exact: true })).toHaveCount(0);
    if (index < badReplies.length - 1) await page.getByRole("button", { name: "Recheck access" }).click();
  }
  expect(downloads).toBe(0);
});

test("aborts a held export after switching statements and clears detail on a permission failure", async ({ page }) => {
  await mockWorkspace(page);
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let finish!: () => void;
  const finished = new Promise<void>((resolve) => { finish = resolve; });
  let calls = 0;
  let downloads = 0;
  page.on("download", () => { downloads += 1; });
  await page.route(exportPath, async (route) => {
    calls += 1;
    if (calls > 1) return route.fulfill({ status: 403, json: { error: "permission_denied" } });
    try {
      await held;
      await route.fulfill({ status: 200, headers: attachment, body: bytes });
    } catch {
      // The previous statement's download was cancelled.
    } finally {
      finish();
    }
  });
  await page.goto("/applicability-statements");
  await openStatementRecord(page, statement);
  await page.getByRole("button", { name: "Export statement", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Export statement" });
  const oldRequest = page.waitForRequest(exportPath);
  await dialog.getByRole("button", { name: "Download JSON", exact: true }).click();
  try {
    await oldRequest;
    await page.goBack();
    if ((page.viewportSize()?.width ?? 1440) >= 640) {
      const peek = page.getByRole("dialog", { name: statement.title });
      await expect(peek).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(peek).toBeHidden();
    }
    await openStatementRecord(page, second);
  } finally {
    release();
    await finished;
  }
  await expect(page.getByRole("heading", { name: second.title, level: 1 })).toBeVisible();
  await expect(page.getByText("Download started.", { exact: true })).toHaveCount(0);

  await page.getByRole("navigation", { name: "Statement navigation" })
    .getByRole("link", { name: "Applicability statements" }).click();
  await openStatementRecord(page, statement);
  await page.getByRole("button", { name: "Export statement", exact: true }).click();
  await page.getByRole("dialog", { name: "Export statement" }).getByRole("button", { name: "Download JSON", exact: true }).click();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Statement controls" })).toHaveCount(0);
  await expect(page.getByText("Download started.", { exact: true })).toHaveCount(0);
  expect(downloads).toBe(0);
});

test("shows statement export activity with a canonical target alongside legacy events", async ({ page }) => {
  await mockWorkspace(page);
  const legacy = {
    id: "38", kind: "signed_in", memberId: operator.memberId, recordedAt: timestamp,
    checkId: null, auditEngagementId: null, auditItemId: null, externalFindingId: null,
  };
  await page.route("**/api/workspace/activity", (route) => route.fulfill({ json: {
    access: operator, nextBefore: null, events: [
      { ...legacy, id: "39", kind: "applicability_statement_exported", applicabilityStatementId: statement.id, statementTitle: statement.title },
      legacy,
    ],
  } }));
  await page.goto("/?view=activity");
  const table = page.getByRole("table", { name: "Activity events" });
  const rows = table.getByRole("row").filter({ has: page.getByRole("cell") });
  const exported = rows.filter({ hasText: "Statement exported" });
  await expect(exported).toContainText(`Statement: ${statement.title}`);
  // The event names no person, so the member is "Unknown member" and the ID is not the label.
  await expect(exported).toContainText("Unknown member");
  await expect(exported).not.toContainText(operator.memberId);
  await expect(rows.filter({ hasText: "Signed in" })).not.toContainText("Statement:");
  await expect(exported.getByRole("link", { name: statement.title })).toHaveAttribute(
    "href",
    `/applicability-statements?statement=${statement.id}`,
  );
});
