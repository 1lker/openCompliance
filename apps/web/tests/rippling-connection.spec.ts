import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { HrPerson, RipplingConnection, RipplingDevice, RipplingRun } from "../src/rippling-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";

type TestCatalog = components["schemas"]["TestCatalog"];
type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const path = "**/api/connectors/rippling";
const catalogPath = "**/api/test-catalog";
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

function catalogEntry(
  ruleId: string,
  title: string,
  provider: TestCatalogEntry["provider"],
  scope?: { result: "passed" | "failed" | "insufficient_evidence"; checkId: string; checkedAt: string },
): TestCatalogEntry {
  return {
    ruleId,
    title,
    provider,
    version: `${ruleId}@1`,
    permissions: [],
    resourceScope: "Connected Rippling company.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Fix the underlying finding and run again.",
    versions: [{
      version: `${ruleId}@1`,
      checks: title,
      passesWhen: "All items pass.",
      failsWhen: "Any item fails.",
      insufficientWhen: "Data could not be read in full.",
    }],
    connectorHealth: "configured",
    state: scope ? "run" : "never_run",
    scopes: scope ? [{
      targetId: "rippling-company",
      targetName: "Rippling",
      result: scope.result,
      ruleVersion: `${ruleId}@1`,
      versionKnown: true,
      checkId: scope.checkId,
      checkedAt: scope.checkedAt,
      coverage: "complete",
      coverageReasons: [],
      runReason: null,
      lastCompleteRunAt: scope.checkedAt,
    }] : [],
  };
}

function defaultCatalog(access: WorkspaceAccess = operator): TestCatalog {
  return {
    access,
    entries: [
      catalogEntry(
        "rippling.device-disk-encryption",
        "Disk encryption of computers managed through Rippling",
        "rippling",
        { result: "failed", checkId: "check-rippling-disk-encryption", checkedAt: finishedAt },
      ),
      catalogEntry(
        "rippling.leavers-have-end-date",
        "People who left have an end date recorded",
        "rippling",
        { result: "passed", checkId: "check-rippling-leavers", checkedAt: finishedAt },
      ),
      catalogEntry(
        "google-workspace.leavers-suspended",
        "Accounts of people who left are suspended",
        "google_workspace",
        { result: "failed", checkId: "check-google-leavers", checkedAt: "2026-12-05T08:00:00Z" },
      ),
      catalogEntry(
        "slack.leavers-deactivated",
        "Slack accounts of people who left are deactivated",
        "slack",
        { result: "passed", checkId: "check-slack-leavers", checkedAt: "2026-12-05T08:30:00Z" },
      ),
    ],
    unknown: [],
  };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  if (access.role === "operator") {
    await page.route(catalogPath, (route) => route.fulfill({ json: defaultCatalog(access) }));
  }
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

/** Fills the period form and lists it. */
async function showPeriod(page: Page, from: string, to: string) {
  const region = page.getByRole("region", { name: "Joiners and leavers" });
  await region.getByLabel("From").fill(from);
  await region.getByLabel("To").fill(to);
  await region.getByRole("button", { name: "Show" }).click();
  return region;
}

function deviceRows(page: Page) {
  return page.getByRole("table", { name: "Rippling devices" }).getByRole("row").filter({ hasText: "SN-" });
}

function testRow(page: Page, title: string) {
  return page.getByRole("table", { name: "Rippling tests" }).getByRole("row").filter({ hasText: title });
}

/** The coverage text inside the device disk encryption row of the Tests table. */
function coverageOf(page: Page) {
  return testRow(page, "Disk encryption of computers managed through Rippling")
    .locator('[data-status-form]:not([data-status-form="badge"])')
    .last();
}

test("Tests table lists every test that runs on or reads Rippling and links each to its test page", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/rippling");

  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("heading", { name: "Rippling", level: 1 })).toBeVisible();
  await expect(header).toContainText("Connected");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts).not.toContainText("1 company");
  await expect(facts).not.toContainText("Connected");

  const deviceTest = testRow(page, "Disk encryption of computers managed through Rippling");
  await expect(deviceTest.getByRole("link", { name: "Disk encryption of computers managed through Rippling" }))
    .toHaveAttribute("href", "/tests?rule=rippling.device-disk-encryption");
  await expect(deviceTest).toContainText("Failed");
  await expect(deviceTest.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-rippling-disk-encryption/);

  const leaversEndDate = testRow(page, "People who left have an end date recorded");
  await expect(leaversEndDate.getByRole("link", { name: "People who left have an end date recorded" }))
    .toHaveAttribute("href", "/tests?rule=rippling.leavers-have-end-date");
  await expect(leaversEndDate).toContainText("Passed");
  await expect(leaversEndDate.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-rippling-leavers/);

  const googleLeavers = testRow(page, "Accounts of people who left are suspended");
  await expect(googleLeavers.getByRole("link", { name: "Accounts of people who left are suspended" }))
    .toHaveAttribute("href", "/tests?rule=google-workspace.leavers-suspended");
  await expect(googleLeavers).toContainText("Failed");
  await expect(googleLeavers.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-google-leavers/);

  const slackLeavers = testRow(page, "Slack accounts of people who left are deactivated");
  await expect(slackLeavers.getByRole("link", { name: "Slack accounts of people who left are deactivated" }))
    .toHaveAttribute("href", "/tests?rule=slack.leavers-deactivated");
  await expect(slackLeavers).toContainText("Reads Rippling's people roster");
  await expect(slackLeavers).toContainText("Passed");
  await expect(slackLeavers.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-slack-leavers/);

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("each device in scope shows its own standing, and devices out of scope are not listed", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.goto("/rippling");
  await expect(page.getByRole("heading", { name: "Rippling", level: 1 })).toBeVisible();
  const deviceTest = testRow(page, "Disk encryption of computers managed through Rippling");
  await expect(deviceTest).toContainText("Failed");
  await expect(deviceTest.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-rippling-disk-encryption/);
  const devicesRegion = page.getByRole("region", { name: "Devices" });
  await expect(devicesRegion.getByRole("link", { name: /Settings page/ })).toHaveAttribute("href", "/tests?rule=rippling.device-disk-encryption");
  await expect(deviceRows(page)).toHaveCount(4);
  await expect(deviceRows(page).filter({ hasText: "SN-dev-unencrypted" })).toContainText("Not encrypted");
  await expect(deviceRows(page).filter({ hasText: "SN-dev-encrypted" })).toContainText("Encrypted");
  await expect(deviceRows(page).filter({ hasText: "SN-dev-null-state" })).toContainText("No encryption state");
  await expect(deviceRows(page).filter({ hasText: "SN-dev-stale-sync" })).toContainText("Sync too old");
  // Each row keeps the last sync that explains its standing, also stacked below 640 px.
  await expect(deviceRows(page).filter({ has: page.locator("time[datetime='2026-12-04T09:00:00Z']") })).toHaveCount(4);
  for (const outside of ["SN-dev-unmanaged", "SN-dev-phone"]) await expect(page.getByText(outside)).toHaveCount(0);
  // Rippling's own IDs stay off the page: devices by serial number, people by work email.
  for (const id of ["dev-encrypted", "wkr-ana"]) await expect(page.getByText(id, { exact: true })).toHaveCount(0);
  expect(reads).toBe(1);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("the roster counts people by status", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/rippling");
  const roster = page.getByRole("region", { name: "People roster" });
  // Each label is followed by its own value: the counts come from the roster, not from the page.
  await expect(roster.getByText("People", { exact: true })).toBeVisible();
  const text = (await roster.innerText()).replace(/\s+/g, " ");
  for (const [label, value] of [["People", "4"], ["Active", "2"], ["Not started", "1"], ["Left", "1"]]) {
    expect(text, label).toContain(`${label} ${value}`);
  }
  expect(text).not.toContain("Other");
  await expectNoHorizontalOverflow(page);
});

test("people with another status are counted, so the counts add up to People", async ({ page }) => {
  await mockSession(page, operator);
  const roster = [...people, person("wkr-eve", "other", "2025-03-01", null, "eve@northwind.example")];
  await page.route(path, (route) => route.fulfill({ json: connection({ roster: { asOf: finishedAt, complete: true, people: roster } }) }));
  await page.goto("/rippling");
  const region = page.getByRole("region", { name: "People roster" });
  await expect(region.getByText("Other", { exact: true })).toBeVisible();
  const text = (await region.innerText()).replace(/\s+/g, " ");
  for (const [label, value] of [["People", "5"], ["Active", "2"], ["Not started", "1"], ["Left", "1"], ["Other", "1"]]) {
    expect(text, label).toContain(`${label} ${value}`);
  }
});

test("a run that read only part of the company says how much it read and why, each reason in its own words", async ({ page }) => {
  await mockSession(page, operator);
  const latest = run();
  const partial = (coverage: "partial" | "unknown", coverageReasons: string[]) => connection({
    latestRun: run({
      outcome: "insufficient_evidence",
      assessment: { ...latest.assessment, outcome: "insufficient_evidence", coverage, coverageReasons } as RipplingRun["assessment"],
    }),
  });
  let answer = connection();
  await page.route(path, (route) => route.fulfill({ json: answer }));
  const read = async () => {
    await page.goto("/rippling");
    await expect(page.getByRole("region", { name: "Tests" })).toBeVisible();
    return (await coverageOf(page).innerText()).replace(/\s+/g, " ").trim();
  };

  const whole = await read();
  answer = partial("partial", []);
  const bare = await read();
  expect(bare).not.toBe(whole);

  // Every reason the API names reads differently from the others, and from a run with none.
  const reasons = ["missing_permission", "pagination_gap", "rate_limit", "source_unavailable"];
  const details = new Map<string, string>();
  for (const reason of reasons) {
    answer = partial("partial", [reason]);
    const text = await read();
    expect(text, reason).toContain(bare);
    details.set(reason, text.slice(bare.length));
    expect(details.get(reason), reason).not.toBe("");
  }
  expect(new Set(details.values()).size).toBe(reasons.length);

  // A run that read nothing shows its reason too, and several reasons show every one.
  answer = partial("unknown", ["missing_permission", "rate_limit"]);
  const unread = await read();
  expect(unread).not.toBe(bare);
  for (const reason of ["missing_permission", "rate_limit"]) {
    expect(unread, reason).toContain(details.get(reason)!.replace(/^[\s·]+/, ""));
  }
  await expect(testRow(page, "Disk encryption of computers managed through Rippling").getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-rippling-disk-encryption/);
});

test("an unset parameter reads Not set and the page warns before any other notice but a failure", async ({ page }) => {
  await mockSession(page, operator);
  const undecided = run({ outcome: "insufficient_evidence" });
  undecided.assessment = {
    ...undecided.assessment, outcome: "insufficient_evidence", missingParameters: ["maxDaysSinceMdmSync"],
    devices: devices.map((item) => item.standing === "out_of_scope" ? item : { ...item, standing: "not_decided" }),
  };
  // The roster was not read in full either, which would have its own notice if nothing more pressing had one.
  await page.route(path, (route) => route.fulfill({
    json: connection({
      parameters: { platforms: ["MACOS", "WINDOWS"], maxDaysSinceMdmSync: null }, latestRun: undecided,
      roster: { asOf: finishedAt, complete: false, people: [] },
    }),
  }));
  await page.goto("/rippling");
  const devicesRegion = page.getByRole("region", { name: "Devices" });
  await expect(devicesRegion).toContainText("Not set");
  await expect(page.getByRole("status").filter({ hasText: "Sync window" })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "roster" })).toHaveCount(0);
  await expect(testRow(page, "Disk encryption of computers managed through Rippling")).toContainText("Insufficient evidence");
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
  // A last day before the first is the To field's own error.
  await expect(region.getByLabel("To")).toHaveAttribute("aria-invalid", "true");
  await expect(region.getByLabel("From")).not.toHaveAttribute("aria-invalid", "true");
  await region.getByLabel("To").fill("2026-03-31");
  await expect(region.getByLabel("To")).not.toHaveAttribute("aria-invalid", "true");
  await show.click();
  const joiner = region.getByRole("table", { name: "Joiners" }).getByRole("row").filter({ hasText: "ben@northwind.example" });
  const leaver = region.getByRole("table", { name: "Leavers" }).getByRole("row").filter({ hasText: "cleo@northwind.example" });
  await expect(joiner).toHaveCount(1);
  await expect(leaver).toHaveCount(1);
  // Each person's status stays in the row, also stacked below 640 px.
  await expect(joiner).toContainText("Active");
  await expect(leaver).toContainText("Left");
  expect(asked).toEqual(["?from=2026-01-01&to=2026-03-31"]);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("a roster not read in full lists nobody and asks for no period", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({ roster: { asOf: finishedAt, complete: false, people: [] } }),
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

test("a roster the API calls incomplete for the period reads the roster again, so the whole page says it was not read in full", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({
      json: reads === 1 ? connection() : connection({ roster: { asOf: finishedAt, complete: false, people: [] } }),
    });
  });
  await page.route(periodPath, (route) => route.fulfill({ status: 409, json: { error: "roster_incomplete" } }));
  await page.goto("/rippling");
  const answered = page.waitForResponse(periodPath);
  const region = await showPeriod(page, "2026-01-01", "2026-03-31");
  expect((await answered).status()).toBe(409);
  await expect(region.getByLabel("From")).toBeDisabled();
  await expect(region.getByRole("button", { name: "Show" })).toBeDisabled();
  await expect(page.getByRole("status").filter({ hasText: "roster" })).toBeVisible();
  // The roster read in part lists nobody: no count is shown for it.
  await expect(page.getByRole("region", { name: "People roster" }).getByText("Active", { exact: true })).toHaveCount(0);
  expect(reads).toBe(2);
  await expect(region.getByRole("table")).toHaveCount(0);
  // An incomplete roster is an answer, not a failure: nothing offers to read it again.
  await expect(region.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByText("roster_incomplete")).toHaveCount(0);
});

test("Show for the period on screen reads it again, also after the read failed", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  let failing = true;
  const asked: string[] = [];
  await page.route(periodPath, (route) => {
    asked.push(new URL(route.request().url()).search);
    return failing
      ? route.fulfill({ status: 500, json: { error: "internal" } })
      : route.fulfill({ json: { access: operator, joiners: [people[1]], leavers: [people[2]] } });
  });
  await page.goto("/rippling");
  const region = await showPeriod(page, "2026-01-01", "2026-03-31");
  const retry = region.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  failing = false;
  const show = region.getByRole("button", { name: "Show" });
  await show.click();
  await expect(region.getByRole("table", { name: "Joiners" })).toBeVisible();
  await expect(retry).toHaveCount(0);
  await show.click();
  await expect.poll(() => asked.length).toBe(3);
  await expect(region.getByRole("table", { name: "Joiners" })).toBeVisible();
  expect(new Set(asked)).toEqual(new Set(["?from=2026-01-01&to=2026-03-31"]));
});

test("a newer roster lists the period on screen again", async ({ page }) => {
  await mockSession(page, operator);
  const later = "2026-12-06T09:00:00Z";
  let current = connection();
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    current = connection({
      latestRun: run({ startedAt: "2026-12-06T08:59:30Z", finishedAt: later }), roster: { asOf: later, complete: true, people },
    });
    return route.fulfill({ status: 202, json: current });
  });
  const hired = person("wkr-eve", "active", "2026-02-02", null, "eve@northwind.example");
  const asked: string[] = [];
  await page.route(periodPath, (route) => {
    asked.push(new URL(route.request().url()).search);
    const joiners = asked.length === 1 ? [people[1]] : [people[1], hired];
    return route.fulfill({ json: { access: operator, joiners, leavers: [people[2]] } });
  });
  await page.goto("/rippling");
  const region = await showPeriod(page, "2026-01-01", "2026-03-31");
  const joiners = region.getByRole("table", { name: "Joiners" }).getByRole("row");
  await expect(joiners.filter({ hasText: "ben@northwind.example" })).toHaveCount(1);
  await expect(joiners.filter({ hasText: "eve@northwind.example" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(joiners.filter({ hasText: "eve@northwind.example" })).toHaveCount(1);
  expect(asked).toEqual(["?from=2026-01-01&to=2026-03-31", "?from=2026-01-01&to=2026-03-31"]);
});

test("editing a listed period hides its tables until Show lists the new one", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  const asked: string[] = [];
  await page.route(periodPath, (route) => {
    asked.push(new URL(route.request().url()).search);
    return route.fulfill({ json: { access: operator, joiners: [people[1]], leavers: [people[2]] } });
  });
  await page.goto("/rippling");
  const region = await showPeriod(page, "2026-01-01", "2026-03-31");
  await expect(region.getByRole("table", { name: "Joiners" })).toBeVisible();
  await region.getByLabel("To").fill("2026-02-28");
  await expect(region.getByRole("table")).toHaveCount(0);
  await region.getByRole("button", { name: "Show" }).click();
  await expect(region.getByRole("table", { name: "Joiners" })).toBeVisible();
  expect(asked).toEqual(["?from=2026-01-01&to=2026-03-31", "?from=2026-01-01&to=2026-02-28"]);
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
  await expect(testRow(page, "Disk encryption of computers managed through Rippling")).toContainText("Insufficient evidence");
  await expect(page.getByRole("table", { name: "Rippling devices" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Joiners and leavers" })).toHaveCount(0);
  const list = page.getByRole("list", { name: "Rippling access" });
  await expect(list.getByRole("listitem").filter({ hasText: "Not checked yet" })).toHaveCount(3);
  await expect(page.getByText("token_refused")).toHaveCount(0);
});

test("a scope the token lacks is marked missing in the access list", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({}, ["devices.read"]) }));
  await page.goto("/rippling");
  await expect(page.getByRole("status").filter({ hasText: "devices.read" })).toBeVisible();
  const list = page.getByRole("list", { name: "Rippling access" });
  await expect(list.getByRole("listitem")).toHaveCount(3);
  await expect(list.getByRole("listitem").filter({ hasText: "devices.read" })).toContainText("Missing");
  await expect(list.getByRole("listitem").filter({ hasText: "workers.read" })).toContainText("Granted");
  await expectNoHorizontalOverflow(page);
});

test("Run now posts the signed-in member and shows the run in progress", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(catalogPath, (route) => route.fulfill({
    json: {
      access: operator,
      entries: [
        catalogEntry("rippling.device-disk-encryption", "Disk encryption of computers managed through Rippling", "rippling"),
        catalogEntry("rippling.leavers-have-end-date", "People who left have an end date recorded", "rippling"),
        catalogEntry("google-workspace.leavers-suspended", "Accounts of people who left are suspended", "google_workspace"),
        catalogEntry("slack.leavers-deactivated", "Slack accounts of people who left are deactivated", "slack"),
      ],
      unknown: [],
    } satisfies TestCatalog,
  }));
  const posts: unknown[] = [];
  let current = connection({ latestRun: null, roster: null });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });
  await page.goto("/rippling");
  // Before the first run, every test row appears as Not run and the roster names the step that fills it.
  await expect(testRow(page, "Disk encryption of computers managed through Rippling")).toContainText("Not run");
  await expect(testRow(page, "People who left have an end date recorded")).toContainText("Not run");
  await expect(testRow(page, "Accounts of people who left are suspended")).toContainText("Not run");
  await expect(testRow(page, "Slack accounts of people who left are deactivated")).toContainText("Not run");
  await expect(page.getByRole("region", { name: "People roster" })).toContainText("Run now");
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByRole("region", { name: "Tests" }).getByText("Run in progress").first()).toBeVisible();
  await expect(testRow(page, "Accounts of people who left are suspended")).not.toContainText("Run in progress");
  await expect(testRow(page, "Slack accounts of people who left are deactivated")).not.toContainText("Run in progress");
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("Run again while another run holds the company says so without the API's code", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 409, json: { error: "rippling_run_in_progress" } }));
  await page.goto("/rippling");
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run again" }).click();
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
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-05T21:00:00Z" : null,
    };
    return route.fulfill({ json: current });
  });
  const member = { workspaceId: operator.workspaceId, memberId: operator.memberId };
  await page.goto("/rippling");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await dialog.getByLabel("Interval (hours)").fill("12");
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  expect(posts).toEqual([{ ...member, intervalHours: 12, enabled: true }]);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  const menu = page.getByRole("button", { name: "Rippling connection actions" });
  await expect(menu).toBeVisible();
  await expect(facts).toContainText("Every 12 hours");

  await menu.click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const edit = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(edit.getByLabel("Interval (hours)")).toHaveValue("12");
  await edit.getByLabel("Interval (hours)").fill("6");
  await edit.getByRole("button", { name: "Save schedule" }).click();
  await expect(edit).toBeHidden();
  await expect(facts).toContainText("Every 6 hours");

  await menu.click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(notifications(page).getByText("Schedule turned off")).toBeVisible();
  expect(posts).toEqual([
    { ...member, intervalHours: 12, enabled: true },
    { ...member, intervalHours: 6, enabled: true },
    { ...member, intervalHours: 6, enabled: false },
  ]);
  await expect(facts).toContainText("Off");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
});

test("the header menu links to Setup check and Connectors, and Disconnect confirms before stopping runs", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection();
  let disconnected = 0;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route("**/api/connectors/inventory/rippling/disconnect", (route) => {
    disconnected += 1;
    current = connection({ disconnected: true, nextRunAt: null });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "rippling",
          collection: "disconnected",
          health: "disconnected",
          healthReason: null,
          resources: [],
          secretReference: { source: "file", reference: "/run/secrets/rippling_token" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
          lastAttemptAt: finishedAt,
          lastCompleteRunAt: finishedAt,
          lastRunCoverage: "complete",
          nextRunAt: null,
          collectedResource: null,
          secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });
  await page.goto("/rippling");

  const menu = page.getByRole("button", { name: "Rippling connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect Rippling?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  expect(disconnected).toBe(1);
  await expect(page.getByRole("main").getByText("Rippling is disconnected", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Reconnect" })).toBeVisible();
});

test("Run again after the session ended goes back to sign-in", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 401, json: { error: "unauthorized" } }));
  await page.goto("/rippling");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("a connection that could not be loaded loads on Retry", async ({ page }) => {
  await mockSession(page, operator);
  let failing = true;
  await page.route(path, (route) => (
    failing ? route.fulfill({ status: 500, json: { error: "internal" } }) : route.fulfill({ json: connection() })
  ));
  await page.goto("/rippling");
  const failure = page.getByRole("alert").filter({ has: page.getByRole("heading", { name: "Could not load the Rippling connection" }) });
  await expect(failure).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);
  failing = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(failure).toHaveCount(0);
});

test("surfaces test-catalog load and refresh failures in the page notice without false Not run rows and recovers on Retry", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  let catalogReads = 0;
  let releaseFirstRead: (() => void) | null = null;
  let failCatalog = true;
  await page.route(catalogPath, async (route) => {
    catalogReads += 1;
    if (catalogReads === 1) {
      await new Promise<void>((resolve) => { releaseFirstRead = resolve; });
    }
    if (failCatalog) {
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    return route.fulfill({ json: defaultCatalog(operator) });
  });

  await page.goto("/rippling");
  await expect(page.getByRole("region", { name: "Tests" })).toBeVisible();
  // While the tests catalog is still loading, leaver tests must never appear as Not run.
  await expect(testRow(page, "People who left have an end date recorded")).not.toContainText("Not run");
  await expect(testRow(page, "Accounts of people who left are suspended")).not.toContainText("Not run");
  await expect(testRow(page, "Slack accounts of people who left are deactivated")).not.toContainText("Not run");

  releaseFirstRead!();
  const loadNotice = page.getByRole("main").getByRole("alert").filter({ hasText: /tests catalog/i });
  await expect(loadNotice).toBeVisible();
  await expect(testRow(page, "People who left have an end date recorded")).not.toContainText("Not run");
  await expect(testRow(page, "Accounts of people who left are suspended")).not.toContainText("Not run");
  await expect(testRow(page, "Slack accounts of people who left are deactivated")).not.toContainText("Not run");

  failCatalog = false;
  await page.getByRole("main").getByRole("button", { name: "Retry", exact: true }).click();
  await expect.poll(() => catalogReads).toBe(2);
  await expect(loadNotice).toHaveCount(0);
  await expect(testRow(page, "People who left have an end date recorded")).toContainText("Passed");
  await expect(testRow(page, "Accounts of people who left are suspended")).toContainText("Failed");
  await expect(testRow(page, "Slack accounts of people who left are deactivated")).toContainText("Passed");

  // A later refresh failure keeps the loaded catalog results and offers Retry in a warning notice.
  failCatalog = true;
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 202, json: connection({ running: true }) }));
  await page.getByRole("button", { name: "Run again" }).click();
  const refreshNotice = page.getByRole("main").getByRole("status").filter({ hasText: /tests catalog/i });
  await expect(refreshNotice).toBeVisible();
  await expect(testRow(page, "People who left have an end date recorded")).toContainText("Passed");
  await expect(testRow(page, "Accounts of people who left are suspended")).toContainText("Failed");
  await expect(testRow(page, "Slack accounts of people who left are deactivated")).toContainText("Passed");

  failCatalog = false;
  await page.getByRole("main").getByRole("button", { name: "Retry", exact: true }).click();
  await expect.poll(() => catalogReads).toBeGreaterThanOrEqual(4);
  await expect(refreshNotice).toHaveCount(0);
});

test("compares run and catalog timestamps numerically when choosing the latest result", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({
      latestRun: run({
        finishedAt: "2026-12-05T09:00:00Z",
        outcome: "failed",
        checkId: "check-device-whole-second-older",
      }),
    }),
  }));
  await page.route(catalogPath, (route) => route.fulfill({
    json: {
      access: operator,
      entries: [
        catalogEntry(
          "rippling.device-disk-encryption",
          "Disk encryption of computers managed through Rippling",
          "rippling",
          { result: "passed", checkId: "check-device-fractional-newer", checkedAt: "2026-12-05T09:00:00.500Z" },
        ),
        {
          ...catalogEntry(
            "rippling.leavers-have-end-date",
            "People who left have an end date recorded",
            "rippling",
          ),
          state: "run",
          scopes: [
            {
              targetId: "rippling-company",
              targetName: "Rippling",
              result: "failed",
              ruleVersion: "rippling.leavers-have-end-date@1",
              versionKnown: true,
              checkId: "check-leaver-whole-second-older",
              checkedAt: "2026-12-05T08:00:00Z",
              coverage: "complete",
              coverageReasons: [],
              runReason: null,
              lastCompleteRunAt: "2026-12-05T08:00:00Z",
            },
            {
              targetId: "rippling-company",
              targetName: "Rippling",
              result: "passed",
              ruleVersion: "rippling.leavers-have-end-date@1",
              versionKnown: true,
              checkId: "check-leaver-fractional-newer",
              checkedAt: "2026-12-05T08:00:00.500Z",
              coverage: "complete",
              coverageReasons: [],
              runReason: null,
              lastCompleteRunAt: "2026-12-05T08:00:00.500Z",
            },
          ],
        },
        catalogEntry(
          "google-workspace.leavers-suspended",
          "Accounts of people who left are suspended",
          "google_workspace",
          { result: "passed", checkId: "check-google-leavers", checkedAt: "2026-12-05T08:00:00Z" },
        ),
        catalogEntry(
          "slack.leavers-deactivated",
          "Slack accounts of people who left are deactivated",
          "slack",
          { result: "passed", checkId: "check-slack-leavers", checkedAt: "2026-12-05T08:30:00Z" },
        ),
      ],
      unknown: [],
    } satisfies TestCatalog,
  }));

  await page.goto("/rippling");
  const deviceRow = testRow(page, "Disk encryption of computers managed through Rippling");
  await expect(deviceRow).toContainText("Passed");
  await expect(deviceRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-device-fractional-newer/);

  const leaverRow = testRow(page, "People who left have an end date recorded");
  await expect(leaverRow).toContainText("Passed");
  await expect(leaverRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-leaver-fractional-newer/);
});

test("a connection the page cannot read in full is a load failure, and the undecided standings it adds are listed", async ({ page }) => {
  await mockSession(page, operator);
  const latest = run();
  const malformed: [what: string, payload: unknown][] = [
    ["coverage", connection({ latestRun: { ...latest, assessment: { ...latest.assessment, coverage: "most" } } as unknown as RipplingRun })],
    ["coverage reason", connection({ latestRun: { ...latest, assessment: { ...latest.assessment, coverage: "partial", coverageReasons: ["a_new_reason"] } } as unknown as RipplingRun })],
    ["zero interval", connection({ schedule: { enabled: true, intervalHours: 0 } })],
    ["fractional interval", connection({ schedule: { enabled: true, intervalHours: 1.5 } })],
    ["calendar date", connection({ roster: { asOf: finishedAt, complete: true, people: [person("wkr-ana", "active", "2026-02-31", null, "ana@northwind.example")] } })],
  ];
  let answer: unknown = null;
  await page.route(path, (route) => route.fulfill({ json: answer }));
  for (const [what, payload] of malformed) {
    answer = payload;
    await page.goto("/rippling");
    await expect(page.getByRole("heading", { name: "Could not load the Rippling connection" }), what).toBeVisible();
  }

  const undecided = run({ outcome: "insufficient_evidence" });
  undecided.assessment = {
    ...undecided.assessment, outcome: "insufficient_evidence", inScope: 2, encrypted: 0, notEncrypted: 0, undecided: 2,
    devices: [
      device("dev-no-lifecycle", "MACOS", "lifecycle_unknown", "ana@northwind.example"),
      device("dev-other-platform", "LINUX", "platform_unknown", "ben@northwind.example"),
    ],
  };
  answer = connection({ latestRun: undecided });
  await page.goto("/rippling");
  await expect(deviceRows(page)).toHaveCount(2);
  for (const code of ["lifecycle_unknown", "platform_unknown"]) await expect(page.getByText(code)).toHaveCount(0);
});

test("an operator whose server has no Rippling company sees Not set up and no actions", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: defaultCatalog(operator) });
  });
  await page.route(path, (route) => route.fulfill({
    json: connection({
      configured: false, health: "not_configured", schedule: null, nextRunAt: null, latestRun: null, roster: null,
      parameters: { platforms: null, maxDaysSinceMdmSync: null },
    }),
  }));
  await page.goto("/rippling");
  const group = page.getByRole("group", { name: "Rippling" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(group.getByRole("heading")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  expect(catalogReads).toBe(0);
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
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Rippling", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  expect(reads).toBe(0);
});

test("loading Rippling test cells stay decorative without unnamed status live regions", async ({ page }) => {
  let releaseCatalog!: () => void;
  const catalogHeld = new Promise<void>((resolve) => { releaseCatalog = resolve; });
  await mockSession(page, operator);
  await page.route(catalogPath, async (route) => {
    await catalogHeld;
    return route.fulfill({ json: defaultCatalog(operator) });
  });
  await page.route(path, (route) => route.fulfill({ json: connection() }));

  await page.goto("/rippling");
  const table = page.getByRole("table", { name: "Rippling tests" });
  const leaverRow = testRow(page, "People who left have an end date recorded");
  await expect(leaverRow).toBeVisible();

  try {
    await expect(table.getByRole("status")).toHaveCount(0);
    await expect(table.locator('[aria-busy="true"]')).toHaveCount(0);
  } finally {
    releaseCatalog();
  }

  await expect(leaverRow).toContainText("Passed");
});
