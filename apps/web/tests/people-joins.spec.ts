import { expect, test, type Page, type Request } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  PeopleJoinsRunResult,
  PeopleJoinsRunSummary,
  PeopleJoinsScreeningImportSummary,
  PeopleJoinsStatus,
  PeopleJoinsTrainingImportSummary,
} from "../src/people-joins/transport";
import { scanAccessibility } from "./support/accessibility";
import { notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const statusPath = /\/api\/people-joins$/;
const writePath = /\/api\/people-joins\/(?:screening-imports|training-imports|runs)(?:\?|$)/;
const setupNote = "No direct pre-employment screening connector exists until a vendor confirms a read-only credential.";
const roster = {
  providers: ["bamboohr"], sourceLabel: "BambooHR", asOf: "2026-12-04T06:00:00Z", complete: true, peopleCount: 12, conflictCount: 0,
} satisfies NonNullable<PeopleJoinsStatus["hrRosterSources"]>;

const empty: PeopleJoinsStatus = {
  access: operator,
  health: "configured",
  hrRosterSources: roster,
  connectedHrProviders: ["bamboohr"],
  latestScreeningImport: null,
  latestTrainingImport: null,
  apiTrainingSnapshots: [],
  latestRun: null,
  importsAfterLatestRun: [],
  setupNote,
};

const screeningFile: PeopleJoinsScreeningImportSummary = {
  id: "1", sourceKind: "screening_csv", sourceName: "Vendor screening export", fileName: "screening.csv",
  sourceSha256: "a".repeat(64), complete: true, recordCount: 12, importedByMemberId: operator.memberId,
  importedAt: "2026-12-04T06:05:00Z",
};

const run: PeopleJoinsRunSummary = {
  id: "7", requestedByMemberId: operator.memberId, startedAt: "2026-12-04T06:10:00Z", finishedAt: "2026-12-04T06:10:04Z",
  complete: false, backgroundCheckId: "check-bg", trainingOnHireCheckId: "check-hire", trainingAnnualCheckId: "check-annual",
  outcomes: { backgroundCheck: "passed", trainingOnHire: "insufficient_evidence", trainingAnnual: "failed" },
};

const ranChecks: PeopleJoinsRunResult = {
  access: operator,
  run,
  backgroundCheck: { checkId: "check-bg", outcome: "passed", coverage: "complete", reasons: [] },
  trainingOnHire: { checkId: "check-hire", outcome: "insufficient_evidence", coverage: "partial", reasons: ["unconfirmed_roster"] },
  trainingAnnual: { checkId: "check-annual", outcome: "failed", coverage: "complete", reasons: [] },
};

type Write = { method: string; url: URL; contentType: string | undefined; body: string };

/** What the server answers to one write; the page's view of the status follows a write the server kept. */
type Answer = (write: Write, state: PeopleJoinsStatus) => { status: number; json: unknown; state?: PeopleJoinsStatus };

const kept: Answer = (write, state) => {
  if (write.url.pathname.endsWith("/runs")) {
    return { status: 201, json: ranChecks, state: { ...state, health: "degraded", latestRun: run } };
  }
  const base = {
    id: "2", sourceName: write.url.searchParams.get("sourceName") ?? "Imported file", fileName: write.url.searchParams.get("fileName"),
    sourceSha256: "b".repeat(64), complete: write.url.searchParams.get("complete") !== "false", recordCount: 2,
    importedByMemberId: operator.memberId, importedAt: "2026-12-05T09:00:00Z",
  };
  if (write.url.pathname.endsWith("/screening-imports")) {
    const latestScreeningImport: PeopleJoinsScreeningImportSummary = { ...base, sourceKind: "screening_csv" };
    return { status: 201, json: { access: operator, import: latestScreeningImport }, state: { ...state, latestScreeningImport } };
  }
  const sourceKind = write.url.searchParams.get("sourceKind") === "hris_training_csv" ? "hris_training_csv" : "knowbe4_csv";
  const latestTrainingImport: PeopleJoinsTrainingImportSummary = { ...base, sourceKind };
  return { status: 201, json: { access: operator, import: latestTrainingImport }, state: { ...state, latestTrainingImport } };
};

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function serve(page: Page, initial: PeopleJoinsStatus, answer: Answer = kept) {
  let state = initial;
  const writes: Write[] = [];
  await page.route(statusPath, (route) => route.fulfill({ json: state }));
  await page.route(writePath, async (route) => {
    const request: Request = route.request();
    const write: Write = {
      method: request.method(),
      url: new URL(request.url()),
      contentType: request.headers()["content-type"],
      body: request.postData() ?? "",
    };
    writes.push(write);
    const answered = answer(write, state);
    if (answered.status < 300 && answered.state) state = answered.state;
    return route.fulfill({ status: answered.status, json: answered.json });
  });
  return writes;
}

async function open(page: Page, initial: PeopleJoinsStatus = empty, answer?: Answer) {
  await mockSession(page);
  const writes = await serve(page, initial, answer);
  await page.goto("/people-joins");
  await expect(page.getByRole("heading", { name: "People joins", level: 1 })).toBeVisible();
  return writes;
}

const csv = (text: string, name = "screening.csv") => ({ name, mimeType: "text/csv", buffer: Buffer.from(text) });

function region(page: Page, name: string) {
  return page.getByRole("region", { name, exact: true });
}

function fact(page: Page, label: string) {
  return page.locator("dt", { hasText: new RegExp(`^${label}$`) }).locator("xpath=following-sibling::dd[1]");
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

test("before any import or run, each region says so, the setup note shows, and the header offers Run now", { tag: "@narrow" }, async ({ page }) => {
  await open(page);
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("button", { name: "Run now", exact: true })).toBeVisible();
  await expect(fact(page, "HR roster")).toHaveText("BambooHR, 12 people");
  await expect(fact(page, "Latest run")).toHaveText("No run yet");

  const tests = page.getByRole("table", { name: "People joins tests" });
  await expect(tests).toContainText("Every joiner completed a pre-employment background check before starting");
  await expect(tests.getByRole("link", { name: /pre-employment background check/ }))
    .toHaveAttribute("href", /\/tests\?rule=people-joins-background-check-before-start/);
  await expect(tests.getByText("Not run", { exact: true })).toHaveCount(3);
  await expect(tests.getByRole("link", { name: "Open check" })).toHaveCount(0);

  await expect(region(page, "Screening records")).toContainText("No screening file imported yet.");
  await expect(region(page, "Screening records")).toContainText(setupNote);
  await expect(region(page, "Training records")).toContainText("No training file imported yet.");
  await expect(region(page, "Screening records").getByRole("button", { name: "Import screening file", exact: true })).toBeVisible();
  await expect(region(page, "Training records").getByRole("button", { name: "Import training file", exact: true })).toBeVisible();
  await expectAccessible(page);
});

test("a screening file goes to the server as it is chosen, and its record appears with what the server kept", { tag: "@webkit" }, async ({ page, browserName }) => {
  const writes = await open(page);
  const file = "work_email,status\nana@northwind.example,cleared\nbo@northwind.example,cleared\n";
  await region(page, "Screening records").getByRole("button", { name: "Import screening file" }).click();
  const drawer = page.getByRole("dialog", { name: "Import screening file" });
  await drawer.locator('input[type="file"]').setInputFiles(csv(file));
  await drawer.getByRole("textbox", { name: "Source name" }).fill("Vendor screening export");
  await drawer.getByRole("button", { name: "Import file", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  await expect(notifications(page)).toContainText("Screening file imported");
  const screening = region(page, "Screening records");
  await expect(screening).toContainText("screening.csv");
  await expect(screening).toContainText("2 records");
  await expect(screening.getByText("Partial export")).toHaveCount(0);
  await expect(screening).not.toContainText("No screening file imported yet.");

  expect(writes).toHaveLength(1);
  const [write] = writes;
  expect(write?.method).toBe("POST");
  expect(write?.url.pathname).toBe("/api/people-joins/screening-imports");
  expect(write?.contentType).toBe("text/csv");
  // The browser reads nothing of the file: the server gets its bytes as they are. WebKit gives a route no body for a File.
  if (browserName === "chromium") expect(write?.body).toBe(file);
  expect(Object.fromEntries(write?.url.searchParams ?? [])).toEqual({
    fileName: "screening.csv", sourceName: "Vendor screening export", complete: "true",
  });
});

test("a file the server refuses stays out, the drawer names the reason and the row, and a corrected file is kept", { tag: ["@webkit", "@narrow"] }, async ({ page }) => {
  const bad = "work_email,status\nana@northwind.example,cleared\nnot-an-email,cleared\n";
  const answer: Answer = (write, state) => (write.url.searchParams.get("fileName") === "bad-screening.csv"
    ? { status: 400, json: { error: "people_joins_import_invalid", detail: { reason: "invalid_email", row: 3 } } }
    : kept(write, state));
  const writes = await open(page, { ...empty, latestScreeningImport: screeningFile }, answer);
  const screening = region(page, "Screening records");
  await expect(screening).toContainText("screening.csv");
  await screening.getByRole("button", { name: "Import screening file" }).click();
  const drawer = page.getByRole("dialog", { name: "Import screening file" });
  await drawer.locator('input[type="file"]').setInputFiles(csv(bad, "bad-screening.csv"));
  await drawer.getByRole("button", { name: "Import file", exact: true }).click();

  await expect(drawer).toContainText("Row 3 has an email address that is not valid. Nothing was imported.");
  // The refusal names a row, never the cell: nothing of the file is echoed.
  await expect(drawer).not.toContainText("not-an-email");
  await expect(drawer.getByRole("button", { name: "Import file", exact: true })).toBeEnabled();
  await expect(screening).toContainText("12 records");
  await expect(screening).not.toContainText("bad-screening.csv");
  await expect(page.getByText("Screening file imported")).toHaveCount(0);

  await drawer.locator('input[type="file"]').setInputFiles(csv("work_email,status\nana@northwind.example,cleared\n", "fixed-screening.csv"));
  await expect(drawer).not.toContainText("Nothing was imported.");
  await drawer.getByRole("button", { name: "Import file", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(screening).toContainText("fixed-screening.csv");
  expect(writes.map((write) => write.url.searchParams.get("fileName"))).toEqual(["bad-screening.csv", "fixed-screening.csv"]);
});

test("a file too large for the server is named as too large", { tag: "@webkit" }, async ({ page }) => {
  await open(page, empty, () => ({ status: 413, json: { error: "import_too_large" } }));
  await region(page, "Screening records").getByRole("button", { name: "Import screening file" }).click();
  const drawer = page.getByRole("dialog", { name: "Import screening file" });
  await drawer.locator('input[type="file"]').setInputFiles(csv("work_email,status\n"));
  await drawer.getByRole("button", { name: "Import file", exact: true }).click();
  await expect(drawer).toContainText("The file is larger than 3 MiB. Nothing was imported.");
});

test("submitting with no file asks for one and sends nothing", async ({ page }) => {
  const writes = await open(page);
  await region(page, "Training records").getByRole("button", { name: "Import training file" }).click();
  const drawer = page.getByRole("dialog", { name: "Import training file" });
  await drawer.getByRole("button", { name: "Import file", exact: true }).click();
  await expect(drawer).toContainText("Choose a CSV file to import.");
  expect(writes).toEqual([]);
});

test("a training file names where it was exported from, and a partial export is marked so", { tag: "@webkit" }, async ({ page }) => {
  const writes = await open(page);
  await region(page, "Training records").getByRole("button", { name: "Import training file" }).click();
  const drawer = page.getByRole("dialog", { name: "Import training file" });
  await drawer.locator('input[type="file"]').setInputFiles(csv("work_email,status\nana@northwind.example,completed\n", "training.csv"));
  await drawer.getByRole("radio", { name: "HR training export" }).check();
  await drawer.getByRole("checkbox", { name: "Complete export" }).uncheck();
  await drawer.getByRole("button", { name: "Import file", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  await expect(notifications(page)).toContainText("Training file imported");
  const training = region(page, "Training records");
  await expect(training).toContainText("training.csv");
  await expect(training).toContainText("HR training export");
  await expect(training.getByText("Partial export")).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]?.url.pathname).toBe("/api/people-joins/training-imports");
  expect(Object.fromEntries(writes[0]?.url.searchParams ?? [])).toMatchObject({
    fileName: "training.csv", sourceKind: "hris_training_csv", complete: "false",
  });
});

test("training records read through the reporting API are listed beside the file", async ({ page }) => {
  await open(page, {
    ...empty,
    apiTrainingSnapshots: [{ provider: "knowbe4", asOf: "2026-12-04T06:00:00Z", complete: true, recordCount: 9 }],
  });
  const training = region(page, "Training records");
  await expect(training).toContainText("KnowBe4");
  await expect(training).toContainText("9 records");
  await expect(training).not.toContainText("No training file imported yet.");
});

test("a run shows each check's result with a link to the check it recorded and why a check is incomplete", { tag: "@narrow" }, async ({ page }) => {
  const writes = await open(page, { ...empty, latestScreeningImport: screeningFile });
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await header.getByRole("button", { name: "Run now", exact: true }).click();

  await expect(notifications(page)).toContainText("Checks run");
  await expect(header.getByRole("button", { name: "Run again", exact: true })).toBeVisible();
  await expect(header.getByRole("button", { name: "Run now", exact: true })).toHaveCount(0);
  await expect(fact(page, "Latest run").locator(`time[datetime="${run.finishedAt}"]`)).toBeVisible();

  const tests = page.getByRole("table", { name: "People joins tests" });
  await expect(tests).toContainText("Passed");
  await expect(tests).toContainText("Insufficient evidence");
  await expect(tests).toContainText("Failed");
  await expect(tests).toContainText("Partly covered");
  await expect(tests).toContainText("A roster difference is not yet decided");
  await expect(tests.getByRole("link", { name: "Open check" })).toHaveCount(3);
  await expect(tests.getByRole("link", { name: "Open check" }).nth(1)).toHaveAttribute("href", "/evidence?check=check-hire");
  await expect(page.getByText("Some input was missing or partial")).toBeVisible();

  expect(writes).toHaveLength(1);
  expect(writes[0]?.method).toBe("POST");
  expect(writes[0]?.url.pathname).toBe("/api/people-joins/runs");
  await expectAccessible(page);
});

test("the HR roster fact says when the roster was not read in full, when people's records conflict, when a connected HR system has not collected one, and when none is connected", async ({ page }) => {
  const hrRoster = fact(page, "HR roster");
  await open(page, {
    ...empty,
    hrRosterSources: { ...roster, providers: ["bamboohr", "deel"], sourceLabel: "BambooHR and Deel", complete: false, peopleCount: 0 },
    connectedHrProviders: ["bamboohr", "deel"],
  });
  await expect(hrRoster).toContainText("BambooHR and Deel");
  await expect(hrRoster).toContainText("Partly collected");
  // A roster not read in full lists nobody; that is not an empty roster.
  await expect(hrRoster).not.toContainText("0 people");

  await page.unrouteAll({ behavior: "wait" });
  await open(page, { ...empty, hrRosterSources: { ...roster, peopleCount: 10, conflictCount: 2 } });
  await expect(hrRoster).toContainText("BambooHR, 10 people");
  await expect(hrRoster).toContainText("Records conflict");
  await expect(hrRoster).toContainText("2 people");

  // A connected HR system that has not recorded its first roster is named, and its roster is still to come.
  const notConnected = hrRoster.locator('[data-status-form="plain"]', { hasText: "Not connected" });
  await page.unrouteAll({ behavior: "wait" });
  await open(page, { ...empty, hrRosterSources: null, connectedHrProviders: ["rippling"] });
  await expect(hrRoster).toContainText("Rippling");
  await expect(hrRoster.locator('[data-status-form="attention"]')).toContainText("Not collected yet");
  await expect(notConnected).toHaveCount(0);

  // With no HR system connected, also once the last one is disconnected, the page does not wait for a roster.
  await page.unrouteAll({ behavior: "wait" });
  await open(page, { ...empty, hrRosterSources: null, connectedHrProviders: [] });
  await expect(notConnected).toBeVisible();
  await expect(hrRoster.locator('[data-status-form="attention"]')).toHaveCount(0);
});

test("a file imported after the latest run says the results do not include it until the checks run again", async ({ page }) => {
  // The server names each kind whose latest file the latest run did not read.
  const answer: Answer = (write, state) => {
    const answered = kept(write, state);
    if (!answered.state) return answered;
    if (write.url.pathname.endsWith("/runs")) return { ...answered, state: { ...answered.state, importsAfterLatestRun: [] } };
    const kind = write.url.pathname.endsWith("/screening-imports") ? "screening" : "training";
    return { ...answered, state: { ...answered.state, importsAfterLatestRun: [kind] } };
  };
  await open(page, { ...empty, latestScreeningImport: screeningFile, latestRun: run }, answer);
  const tests = region(page, "Tests");
  const predates = tests.getByRole("status").filter({ hasText: "imported after this run" });
  await expect(tests.getByRole("table", { name: "People joins tests" })).toContainText("Passed");
  await expect(predates).toHaveCount(0);

  await region(page, "Screening records").getByRole("button", { name: "Import screening file" }).click();
  const drawer = page.getByRole("dialog", { name: "Import screening file" });
  await drawer.locator('input[type="file"]').setInputFiles(csv("work_email,status\nana@northwind.example,cleared\n", "partial-screening.csv"));
  await drawer.getByRole("checkbox", { name: "Complete export" }).uncheck();
  await drawer.getByRole("button", { name: "Import file", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  // The run still reads Passed, and the page says it predates the partial file.
  await expect(predates).toContainText("screening file");
  await expect(predates).toContainText("Run again to include it");
  await expect(tests.getByRole("table", { name: "People joins tests" })).toContainText("Passed");

  await page.getByRole("button", { name: "Run again", exact: true }).click();
  await expect(notifications(page)).toContainText("Checks run");
  await expect(predates).toHaveCount(0);
});

test("a page loaded after a run shows each check's result and its recorded check", async ({ page }) => {
  await open(page, { ...empty, latestRun: run });
  const tests = page.getByRole("table", { name: "People joins tests" });
  await expect(tests).toContainText("Passed");
  await expect(tests).toContainText("Failed");
  await expect(tests.getByRole("link", { name: "Open check" }).first()).toHaveAttribute("href", "/evidence?check=check-bg");
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toBeVisible();
});

test("a run that conflicts with another change says to run again, and Retry runs it once more", async ({ page }) => {
  let attempts = 0;
  const writes = await open(page, empty, (write, state) => {
    attempts += 1;
    return attempts === 1 ? { status: 409, json: { error: "conflict" } } : kept(write, state);
  });
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await header.getByRole("button", { name: "Run now", exact: true }).click();
  await expect(notifications(page)).toContainText("Run them again");
  await expect(header.getByRole("button", { name: "Run now", exact: true })).toBeEnabled();
  await notifications(page).getByRole("button", { name: "Retry" }).click();
  await expect(header.getByRole("button", { name: "Run again", exact: true })).toBeVisible();
  expect(writes.map((write) => write.url.pathname)).toEqual(["/api/people-joins/runs", "/api/people-joins/runs"]);
});

test("a status that cannot be read offers Retry", async ({ page }) => {
  await mockSession(page);
  let reads = 0;
  await page.route(statusPath, (route) => {
    reads += 1;
    return reads === 1 ? route.fulfill({ status: 500, json: { error: "internal_error" } }) : route.fulfill({ json: empty });
  });
  await page.goto("/people-joins");
  await expect(page.getByRole("heading", { name: "People joins could not be loaded" })).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(region(page, "Screening records")).toBeVisible();
});

test("a signed-in member who is not an operator reaches no People joins read", async ({ page }) => {
  const reviewer = { workspaceId: "northwind", memberId: "lena-fischer", role: "reviewer" } satisfies WorkspaceAccess;
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const reads: string[] = [];
  await page.route(/\/api\/people-joins/, (route) => {
    reads.push(route.request().url());
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/people-joins");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  expect(reads).toEqual([]);
});
