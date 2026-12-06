import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { HrPerson, RipplingConnection, RipplingDevice, RipplingRun } from "../src/rippling-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const path = "**/api/connectors/rippling";
const periodPath = /\/api\/connectors\/rippling\/joiners-and-leavers\?/;
const finishedAt = "2026-12-05T09:00:00Z";

function device(deviceId: string, platform: string, standing: RipplingDevice["standing"], workerEmail: string | null): RipplingDevice {
  return {
    deviceId,
    serialNumber: `SN-${deviceId}`,
    platform,
    workerEmail,
    lastMdmSyncAt: "2026-12-04T09:00:00Z",
    lastCheckinAt: "2026-12-05T07:00:00Z",
    standing,
  };
}

const devices: RipplingDevice[] = [
  device("dev-encrypted", "MACOS", "encrypted", "ana@northwind.example"),
  device("dev-unencrypted", "WINDOWS", "not_encrypted", "ben@northwind.example"),
  device("dev-null-state", "MACOS", "encryption_unknown", "ben@northwind.example"),
  device("dev-stale-sync", "MACOS", "sync_stale", "cleo@northwind.example"),
  device("dev-unmanaged", "MACOS", "out_of_scope", "ben@northwind.example"),
  device("dev-phone", "IOS", "out_of_scope", "ana@northwind.example"),
];

function person(id: string, status: HrPerson["status"], startDate: string, endDate: string | null, workEmail: string): HrPerson {
  return {
    id, status, sourceStatus: status.toUpperCase(), startDate, endDate, workEmail,
    managerId: "wkr-ana", department: "Engineering", title: "Engineer",
  };
}

const people: HrPerson[] = [
  person("wkr-ana", "active", "2023-02-01", null, "ana@northwind.example"),
  person("wkr-ben", "active", "2026-01-05", null, "ben@northwind.example"),
  person("wkr-cleo", "leaver", "2024-06-01", "2026-02-27", "cleo@northwind.example"),
  person("wkr-dev", "not_started", "2027-01-04", null, "dev@northwind.example"),
];

function run(overrides: Partial<RipplingRun> = {}): RipplingRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-05T08:59:30Z",
    finishedAt,
    outcome: "failed",
    failure: null,
    checkId: "check-rippling-disk-encryption",
    assessment: {
      outcome: "failed",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      inScope: 4,
      encrypted: 1,
      notEncrypted: 1,
      undecided: 2,
      devices,
    },
    ...overrides,
  } as RipplingRun;
}

const scopes = [
  ["workers.read", "Each person's status, start and end dates, work email, manager and title, and whose each device is."],
  ["departments.read", "The name of each person's department in the roster."],
  ["devices.read", "The devices Rippling IT manages, with their platform, encryption state and last sync."],
] as const;

function connection(overrides: Partial<RipplingConnection> = {}, missing: string[] = []): RipplingConnection {
  return {
    access: operator,
    configured: true,
    health: "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-06T09:00:00Z",
    running: false,
    scopes: scopes.map(([scope, purpose]) => ({ scope, purpose, granted: !missing.includes(scope) })),
    parameters: { platforms: ["MACOS", "WINDOWS"], maxDaysSinceMdmSync: 7 },
    latestRun: run(),
    roster: { asOf: finishedAt, complete: true, people },
    ...overrides,
  } as RipplingConnection;
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const { content, viewport } = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(content).toBeLessThanOrEqual(viewport);
}

/** Below 640 px the period fields and Show stack, each as wide as the form. */
async function expectPeriodFormStackedWhenNarrow(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 640) return;
  const region = page.getByRole("region", { name: "Joiners and leavers" });
  const form = await region.getByRole("form", { name: "Joiners and leavers period" }).boundingBox();
  const show = await region.getByRole("button", { name: "Show" }).boundingBox();
  const to = await region.getByLabel("To", { exact: true }).boundingBox();
  expect(form && show && to).toBeTruthy();
  expect(Math.abs(show!.width - form!.width)).toBeLessThanOrEqual(1);
  expect(show!.y).toBeGreaterThan(to!.y + to!.height);
}

function deviceRows(page: Page) {
  return page.getByRole("table", { name: "Rippling devices" }).getByRole("row").filter({ hasText: "SN-" });
}

test("each device in scope shows its own standing, and devices out of scope are not listed", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.goto("/rippling");
  await expect(page.getByRole("heading", { name: "Rippling", level: 1 })).toBeVisible();
  const result = page.getByRole("region", { name: "Device disk encryption" });
  await expect(result).toContainText("Failed");
  await expect(result.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-rippling-disk-encryption/);
  await expect(deviceRows(page)).toHaveCount(4);
  await expect(deviceRows(page).filter({ hasText: "SN-dev-unencrypted" })).toContainText("Not encrypted");
  await expect(deviceRows(page).filter({ hasText: "SN-dev-encrypted" })).toContainText("Encrypted");
  await expect(deviceRows(page).filter({ hasText: "SN-dev-null-state" })).toContainText("No encryption state");
  await expect(deviceRows(page).filter({ hasText: "SN-dev-stale-sync" })).toContainText("Sync too old");
  for (const outside of ["SN-dev-unmanaged", "SN-dev-phone"]) await expect(page.getByText(outside)).toHaveCount(0);
  // Rippling's own IDs stay off the page: devices by serial number, people by work email.
  for (const id of ["dev-encrypted", "wkr-ana"]) await expect(page.getByText(id, { exact: true })).toHaveCount(0);
  expect(reads).toBe(1);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("the roster counts people by status and says whether it was read in full", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/rippling");
  const roster = page.getByRole("region", { name: "People roster" });
  // Each label is followed by its own value: the counts come from the roster, not from the page.
  const text = (await roster.innerText()).replace(/\s+/g, " ");
  for (const [label, value] of [["People", "4"], ["Active", "2"], ["Not started", "1"], ["Left", "1"], ["Read in full", "Yes"]]) {
    expect(text, label).toContain(`${label} ${value}`);
  }
  await expectNoHorizontalOverflow(page);
});

test("an unset parameter reads Not set and the page warns before any other notice but a failure", async ({ page }) => {
  await mockSession(page, operator);
  const undecided = run({ outcome: "insufficient_evidence" });
  undecided.assessment = {
    ...undecided.assessment, outcome: "insufficient_evidence", missingParameters: ["maxDaysSinceMdmSync"],
    devices: devices.map((item) => item.standing === "out_of_scope" ? item : { ...item, standing: "not_decided" }),
  };
  await page.route(path, (route) => route.fulfill({
    json: connection({ parameters: { platforms: ["MACOS", "WINDOWS"], maxDaysSinceMdmSync: null }, latestRun: undecided }),
  }));
  await page.goto("/rippling");
  const parameters = page.getByRole("region", { name: "Check parameters" });
  await expect(parameters).toContainText("Not set");
  await expect(page.getByRole("status").filter({ hasText: "Sync window" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Device disk encryption" })).toContainText("Insufficient evidence");
  await expect(deviceRows(page).filter({ hasText: "Not decided" })).toHaveCount(4);
});

test("joiners and leavers are asked for only once both days are chosen, with exactly that period", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  const asked: string[] = [];
  await page.route(periodPath, (route) => {
    asked.push(new URL(route.request().url()).search);
    return route.fulfill({ json: { access: operator, joiners: [people[1]], leavers: [people[2]] } });
  });
  await page.goto("/rippling");
  const region = page.getByRole("region", { name: "Joiners and leavers" });
  const show = region.getByRole("button", { name: "Show" });
  await expect(region.getByLabel("From")).toHaveValue("");
  await expect(region.getByLabel("To")).toHaveValue("");
  await expect(show).toBeDisabled();
  await region.getByLabel("From").fill("2026-01-01");
  await expect(show).toBeDisabled();
  await region.getByLabel("To").fill("2025-12-31");
  await expect(show).toBeDisabled();
  await region.getByLabel("To").fill("2026-03-31");
  await show.click();
  await expect(region.getByRole("table", { name: "Joiners" }).getByRole("row").filter({ hasText: "ben@northwind.example" })).toHaveCount(1);
  await expect(region.getByRole("table", { name: "Leavers" }).getByRole("row").filter({ hasText: "cleo@northwind.example" })).toHaveCount(1);
  expect(asked).toEqual(["?from=2026-01-01&to=2026-03-31"]);
  await expectPeriodFormStackedWhenNarrow(page);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("a roster not read in full lists nobody and asks for no period", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({ roster: { asOf: finishedAt, complete: false, people: people.slice(0, 2) } }),
  }));
  let asked = 0;
  await page.route(periodPath, (route) => {
    asked += 1;
    return route.fulfill({ status: 409, json: { error: "roster_incomplete" } });
  });
  await page.goto("/rippling");
  await expect(page.getByRole("status").filter({ hasText: "roster" })).toBeVisible();
  const region = page.getByRole("region", { name: "Joiners and leavers" });
  await expect(region.getByLabel("From")).toBeDisabled();
  await expect(region.getByRole("button", { name: "Show" })).toBeDisabled();
  await expect(region.getByRole("table")).toHaveCount(0);
  expect(asked).toBe(0);
});

test("a roster the API calls incomplete for the period shows no table and no API code", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(periodPath, (route) => route.fulfill({ status: 409, json: { error: "roster_incomplete" } }));
  await page.goto("/rippling");
  const region = page.getByRole("region", { name: "Joiners and leavers" });
  await region.getByLabel("From").fill("2026-01-01");
  await region.getByLabel("To").fill("2026-03-31");
  await region.getByRole("button", { name: "Show" }).click();
  await expect(region.getByRole("table")).toHaveCount(0);
  // An incomplete roster is an answer, not a failure: nothing offers to read it again.
  await expect(region.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByText("roster_incomplete")).toHaveCount(0);
});

test("a refused token is an error notice, shows no devices or roster, and leaves every scope unchecked", async ({ page }) => {
  await mockSession(page, operator);
  const refused = run({ outcome: "insufficient_evidence", failure: "token_refused" });
  refused.assessment = { ...refused.assessment, outcome: "insufficient_evidence", coverage: "unknown", inScope: 0, encrypted: 0, notEncrypted: 0, undecided: 0, devices: [] };
  await page.route(path, (route) => route.fulfill({
    json: {
      ...connection({ health: "revoked", latestRun: refused, roster: null }),
      scopes: scopes.map(([scope, purpose]) => ({ scope, purpose, granted: null })),
    },
  }));
  await page.goto("/rippling");
  await expect(page.getByRole("alert")).toHaveCount(1);
  await expect(page.getByRole("region", { name: "Device disk encryption" })).toContainText("Insufficient evidence");
  await expect(page.getByRole("table", { name: "Rippling devices" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Joiners and leavers" })).toHaveCount(0);
  const list = page.getByRole("list", { name: "Rippling scopes" });
  await expect(list.getByRole("listitem").filter({ hasText: "Not checked yet" })).toHaveCount(3);
  await expect(page.getByText("token_refused")).toHaveCount(0);
});

test("a scope the token lacks is marked missing in the scope list", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({}, ["devices.read"]) }));
  await page.goto("/rippling");
  await expect(page.getByRole("status").filter({ hasText: "devices.read" })).toBeVisible();
  const list = page.getByRole("list", { name: "Rippling scopes" });
  await expect(list.getByRole("listitem")).toHaveCount(3);
  await expect(list.getByRole("listitem").filter({ hasText: "devices.read" })).toContainText("Missing");
  await expect(list.getByRole("listitem").filter({ hasText: "workers.read" })).toContainText("Granted");
  await expectNoHorizontalOverflow(page);
});

test("Run now posts the signed-in member and shows the run in progress", async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ latestRun: null, roster: null });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });
  await page.goto("/rippling");
  await expect(page.getByRole("button", { name: "Run now" })).toHaveAttribute("data-variant", "secondary");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByRole("region", { name: "Device disk encryption" }).locator('[data-status-form]')).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("Run now while another run holds the company says so without the API's code", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 409, json: { error: "rippling_run_in_progress" } }));
  await page.goto("/rippling");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByText("A run is already in progress")).toBeVisible();
  await expect(page.getByText("rippling_run_in_progress")).toHaveCount(0);
});

test("no schedule runs until an operator enables it, and the saved interval is the one entered", async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ schedule: null, nextRunAt: null });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    posts.push(body);
    current = { ...current, schedule: { enabled: body.enabled, intervalHours: body.intervalHours }, nextRunAt: "2026-12-05T21:00:00Z" };
    return route.fulfill({ json: current });
  });
  await page.goto("/rippling");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await dialog.getByLabel("Interval (hours)").fill("12");
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId, intervalHours: 12, enabled: true }]);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Rippling connection actions" })).toBeVisible();
});

test("an operator whose server has no Rippling company sees Not set up and no actions", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({
      configured: false, health: "not_configured", schedule: null, nextRunAt: null, latestRun: null, roster: null,
      parameters: { platforms: null, maxDaysSinceMdmSync: null },
    }),
  }));
  await page.goto("/rippling");
  await expectNotSetUp(page.getByRole("group", { name: "Rippling" }), { isOperator: true });
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expectAccessible(page);
});

test("reviewers have no Rippling view and read nothing", async ({ page }) => {
  await mockSession(page, reviewer);
  let reads = 0;
  await page.route(`${path}**`, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  });
  await page.goto("/rippling");
  await expect(page.getByRole("link", { name: "Rippling", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
  expect(reads).toBe(0);
});

test("the Connectors screen lists Rippling from its own read and links to its page", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [] } }));
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/connectors");
  const row = page.getByRole("table", { name: "Connectors" }).getByRole("row").filter({ hasText: "Rippling" });
  await expect(row.getByRole("link", { name: "Rippling", exact: true })).toHaveAttribute("href", "/rippling");
  await expectNoHorizontalOverflow(page);
});

test("the Connectors screen lists Rippling as not enabled when the server has no company", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [] } }));
  await page.route(path, (route) => route.fulfill({
    json: connection({ configured: false, health: "not_configured", schedule: null, nextRunAt: null, latestRun: null, roster: null }),
  }));
  await page.goto("/connectors");
  const row = page.getByRole("table", { name: "Connectors" }).getByRole("row").filter({ hasText: "Rippling" });
  await expect(row).toHaveCount(1);
  await expect(row.locator("time")).toHaveCount(0);
  await expect(row.locator('[data-status-form="attention"], [data-status-form="failure"]')).toHaveCount(0);
});
