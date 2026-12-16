import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import { TITLE_MAX } from "../src/vendors/catalog";
import { waitForFiniteAnimations } from "./support/animations";
import { revealFilterCombobox } from "./support/filterBar";
import { person } from "./support/people";
import { widePanelCap } from "./support/widePanelCap";

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

const baseControl: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Every production deployment receives independent peer approval.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-11-20",
  reviewDueOn: "2026-11-20",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "continuous_automated",
  createdByMemberId: priya.id,
  createdAt: "2026-06-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

const dueSoonControl: Control = {
  ...baseControl,
  id: "14",
  title: "Quarterly access review",
  objective: "Review privileged workspace membership every quarter.",
  scope: "Production identity providers",
  ownerMemberId: omar.id,
  owner: omar,
  nextReviewOn: "2026-12-12",
  reviewDueOn: "2026-12-12",
  reviewState: "due_soon",
  freshness: { state: "stale", date: "2026-06-30" },
  evidenceCadence: "periodic_manual",
};

const excludedControl: Control = {
  ...baseControl,
  id: "15",
  title: "Physical server room access",
  objective: "Restrict physical access to hosted server racks.",
  scope: "Data centres",
  ownerMemberId: omar.id,
  owner: omar,
  applicability: "excluded",
  applicabilityRationale: "Infrastructure is hosted exclusively on cloud providers.",
  nextReviewOn: "2027-06-01",
  reviewDueOn: null,
  reviewState: null,
  freshness: { state: "never_provided", date: null },
  evidenceCadence: "one_time_design",
};

const allControls = [baseControl, dueSoonControl, excludedControl];
const owners = [omar, priya];

async function mockSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

function filterAndSort(params: URLSearchParams, source: Control[] = allControls): Control[] {
  const q = params.get("q")?.trim().toLowerCase() ?? "";
  const owner = params.get("owner");
  const review = params.get("review");
  const applicability = params.get("applicability");
  const evidence = params.get("evidenceCadence");
  const sort = params.get("sort");

  let result = source.filter((control) => {
    if (q && !`${control.title} ${control.objective} ${control.scope}`.toLowerCase().includes(q)) return false;
    if (owner && control.ownerMemberId !== owner) return false;
    if (review && control.reviewState !== review) return false;
    if (applicability && control.applicability !== applicability) return false;
    if (evidence && (control.evidenceCadence ?? "not_set") !== evidence) return false;
    return true;
  });

  if (sort === "title_asc") result = [...result].sort((a, b) => a.title.localeCompare(b.title));
  if (sort === "title_desc") result = [...result].sort((a, b) => b.title.localeCompare(a.title));
  if (sort === "next_review_asc") {
    result = [...result].sort((a, b) => (a.reviewDueOn ?? "9999-99-99").localeCompare(b.reviewDueOn ?? "9999-99-99"));
  }
  if (sort === "next_review_desc") {
    result = [...result].sort((a, b) => (b.reviewDueOn ?? "0000-00-00").localeCompare(a.reviewDueOn ?? "0000-00-00"));
  }
  return result;
}

async function mockRegister(page: Page, requests: URLSearchParams[] = []) {
  await page.route(controlsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const params = new URL(route.request().url()).searchParams;
    requests.push(params);
    const controls = filterAndSort(params);
    return route.fulfill({ json: { access: operator, controls, nextBefore: null, hasMore: false, owners } });
  });
}

for (const [evidenceItems, expectedHealth] of [
  [3, "3 items, none current"],
  [1, "1 item, not current"],
  [0, "No evidence"],
] as const) {
  test(`peek reports ${evidenceItems} evidence items with no current evidence`, async ({ page }) => {
    await mockSession(page);
    const control: Control = {
      ...baseControl,
      freshness: { state: "never_provided", date: null },
      health: {
        state: "never_provided", evidenceDate: null, latestCheckResult: null, latestCheckAt: null,
        failedChecks: 0, insufficientChecks: 0, notReportedChecks: 0, passedChecks: 0,
        missingRequiredItems: 0, totalRequiredItems: 0, sourceProvider: null,
        sourceDisconnected: false, sourceExplicitlyDisconnected: false,
        openRemediationCount: 0, openRemediationDueOn: null,
      },
      sectionCounts: {
        evidenceItems, openEvidenceRequests: 0, frameworkRequirements: 0,
        policies: 0, scopeEntries: 0, reviews: 0, activityEvents: 0,
      },
    };
    await page.route(controlsPath, (route) => route.fulfill({
      json: { access: operator, controls: [control], nextBefore: null, hasMore: false, owners },
    }));

    await page.goto(`/controls?peek=control%3A${control.id}`);
    const peek = page.getByRole("dialog", { name: control.title });
    await expect(peek.getByText(expectedHealth, { exact: true })).toBeVisible();
    const evidence = peek.getByRole("listitem").filter({
      has: page.getByRole("link", { name: "Evidence", exact: true }),
    });
    await expect(evidence.getByText(String(evidenceItems), { exact: true })).toBeVisible();
  });
}

test("All and Yours tabs scope the register to the signed-in owner and keep the scope in the URL", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  const requests: URLSearchParams[] = [];
  await mockRegister(page, requests);

  await page.goto("/controls");
  const scope = page.getByRole("navigation", { name: "Control scope", exact: true });
  const all = scope.getByRole("link", { name: "All", exact: true });
  const yours = scope.getByRole("link", { name: "Yours", exact: true });
  await expect(all).toHaveAttribute("aria-current", "page");
  await expect(yours).toHaveAttribute("href", /[?&]owner=priya-shah(?:&|$)/);
  await expect(page.getByRole("link", { name: dueSoonControl.title })).toBeVisible();

  await yours.click();
  await expect(page).toHaveURL(/[?&]owner=priya-shah(?:&|$)/);
  await expect(yours).toHaveAttribute("aria-current", "page");
  expect(requests.at(-1)?.get("owner")).toBe("priya-shah");
  await expect(page.getByRole("link", { name: baseControl.title })).toBeVisible();
  await expect(page.getByRole("link", { name: dueSoonControl.title })).toHaveCount(0);

  await page.reload();
  await expect(yours).toHaveAttribute("aria-current", "page");

  await all.click();
  await expect(page).not.toHaveURL(/[?&]owner=/);
  await expect(all).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("link", { name: dueSoonControl.title })).toBeVisible();
});

test("keeps search, applicability, owner, review and sort filters in the URL across reload", async ({ page }) => {
  await mockSession(page);
  const requests: URLSearchParams[] = [];
  await mockRegister(page, requests);

  await page.goto("/controls");
  await expect(page.getByText("3 controls", { exact: true })).toBeVisible();

  await page.getByRole("searchbox", { name: "Search controls" }).fill("access");
  await expect(page).toHaveURL(/[?&]q=access(?:&|$)/);
  await expect(page.getByRole("link", { name: dueSoonControl.title })).toBeVisible();
  await expect(page.getByRole("link", { name: excludedControl.title })).toBeVisible();
  await expect(page.getByRole("link", { name: baseControl.title })).toHaveCount(0);
  expect(requests.at(-1)?.get("q")).toBe("access");

  await (await revealFilterCombobox(page, "Applicability")).click();
  await page.getByRole("option", { name: "Excluded", exact: true }).click();
  await expect(page).toHaveURL(/[?&]applicability=excluded(?:&|$)/);
  await page.keyboard.press("Escape");
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: excludedControl.title })).toBeVisible();
  await expect(page.getByRole("link", { name: dueSoonControl.title })).toHaveCount(0);
  expect(requests.at(-1)?.get("applicability")).toBe("excluded");

  await page.reload();
  await expect(page.getByRole("searchbox", { name: "Search controls" })).toHaveValue("access");
  await expect(page.getByRole("link", { name: excludedControl.title })).toBeVisible();
  expect(requests.at(-1)?.get("q")).toBe("access");
  expect(requests.at(-1)?.get("applicability")).toBe("excluded");

  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByText("3 controls", { exact: true })).toBeVisible();

  await page.getByRole("combobox", { name: "Owner" }).click();
  await page.getByRole("option", { name: "Omar Haddad", exact: true }).click();
  await expect(page).toHaveURL(/[?&]owner=omar-haddad(?:&|$)/);
  await expect(page.getByText("2 controls", { exact: true })).toBeVisible();

  await (await revealFilterCombobox(page, "Review")).click();
  await page.getByRole("option", { name: "Due soon", exact: true }).click();
  await expect(page).toHaveURL(/[?&]review=due_soon(?:&|$)/);
  await page.keyboard.press("Escape");
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: dueSoonControl.title })).toBeVisible();

  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Title A–Z", exact: true }).click();
  await expect(page).toHaveURL(/[?&]sort=title_asc(?:&|$)/);
  expect(requests.at(-1)?.get("sort")).toBe("title_asc");
  // The order stays readable without opening the menu.
  await expect(page.getByRole("button", { name: "Sort: Title A–Z", exact: true })).toHaveText("Title A–Z");

  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Newest", exact: true }).click();
  await expect(page).toHaveURL(/[?&]sort=newest(?:&|$)/);
  expect(requests.at(-1)?.get("sort")).toBeNull();

  await page.reload();
  await expect(page).toHaveURL(/[?&]sort=newest(?:&|$)/);
  expect(requests.at(-1)?.get("sort")).toBeNull();

  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Due first", exact: true }).click();
  await expect(page).not.toHaveURL(/[?&]sort=/);
  expect(requests.at(-1)?.get("sort")).toBe("next_review_asc");
});

test("shows server review time state and current evidence freshness in the register", async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);

  await page.goto("/controls");
  // The register is grouped by health; each row keeps its own review state and evidence state.
  const row = (title: string) => page.getByRole("main").getByRole("row").filter({ has: page.getByRole("link", { name: title }) });

  await expect(row(baseControl.title)).toContainText("Review overdue");
  await expect(row(baseControl.title).locator('time[datetime="2026-11-20"]')).toBeVisible();
  await expect(row(baseControl.title)).toContainText("Current");

  await expect(row(dueSoonControl.title)).toContainText("Review due");
  await expect(row(dueSoonControl.title).locator('time[datetime="2026-12-12"]')).toBeVisible();
  await expect(row(dueSoonControl.title)).toContainText("Stale");

  // An excluded control says so in place of its evidence state; a missing review date is left out.
  await page.getByRole("button", { name: "Excluded and retired 1", exact: true }).click();
  await expect(row(excludedControl.title)).toContainText("Excluded");
  await expect(row(excludedControl.title)).not.toContainText("Review");
});

test("pages controls with Pagination, keeps filters, and retries a failed page without dropping rows", async ({ page }) => {
  await mockSession(page);
  let failPageTwo = true;
  const requests: URLSearchParams[] = [];
  await page.route(controlsPath, (route) => {
    const params = new URL(route.request().url()).searchParams;
    requests.push(params);
    if (params.get("page") === "2") {
      if (failPageTwo) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      return route.fulfill({ json: { access: operator, controls: [excludedControl], nextBefore: null, hasMore: false, owners } });
    }
    return route.fulfill({ json: { access: operator, controls: [baseControl, dueSoonControl], nextBefore: "14", hasMore: true, owners } });
  });

  await page.goto("/controls?sort=title_asc");
  await expect(page.getByRole("button", { name: "Load older controls" })).toHaveCount(0);
  const pages = page.getByRole("navigation", { name: "Controls pages" });
  const next = pages.getByRole("link", { name: /next/i });
  await expect(next).toHaveAttribute("href", "/controls?sort=title_asc&page=2");

  await next.click();
  await expect(page).toHaveURL("/controls?sort=title_asc&page=2");
  const warning = page.getByRole("status").filter({ hasText: "loaded at" });
  await expect(warning).toBeVisible();
  await expect(page.getByRole("link", { name: baseControl.title })).toBeVisible();

  failPageTwo = false;
  await warning.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("link", { name: excludedControl.title })).toBeVisible();
  expect(requests.at(-1)?.get("page")).toBe("2");
  expect(requests.at(-1)?.get("sort")).toBe("title_asc");

  await page.reload();
  await expect(page.getByRole("link", { name: excludedControl.title })).toBeVisible();

  await pages.getByRole("link", { name: /previous/i }).click();
  await expect(page).toHaveURL("/controls?sort=title_asc");
  await expect(page.getByRole("link", { name: baseControl.title })).toBeVisible();
});

test("opens a control peek from the title link, steps with replace, keeps it across reload and Back, and opens the full record", async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [baseControl], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: operator, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });

  await page.goto("/controls?applicability=applicable");
  const titleLink = page.getByRole("link", { name: baseControl.title });
  await expect(titleLink).toHaveAttribute("href", "/controls?applicability=applicable&peek=control%3A12");
  await titleLink.click();

  await expect(page).toHaveURL("/controls?applicability=applicable&peek=control%3A12");
  await expect(titleLink).toHaveAttribute("aria-current", "true");
  const peek = page.getByRole("dialog", { name: baseControl.title });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("Priya Shah");
  await expect(peek).not.toContainText("No check");
  await expect(peek).toContainText("Overdue");
  await expect(peek).toContainText("Current");
  await expect(peek).toContainText(baseControl.objective);
  // The peek opens each tab of the full record, keeping the register filters for the way back.
  await expect(peek.getByRole("link", { name: "Mappings", exact: true }))
    .toHaveAttribute("href", "/controls/12?tab=mappings&from=applicability%3Dapplicable");

  const fullRecord = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(fullRecord).toHaveAttribute("href", "/controls/12?from=applicability%3Dapplicable");

  // Reload keeps the peek open.
  await page.reload();
  await expect(page.getByRole("dialog", { name: baseControl.title })).toBeVisible();

  // Stepping replaces history so a single Back still closes the peek. The stale control's group (Needs attention)
  // comes before the overdue review's, so it is the previous row.
  await page.getByRole("dialog", { name: baseControl.title }).getByRole("button", { name: "Previous", exact: true }).click();
  await expect(page).toHaveURL("/controls?applicability=applicable&peek=control%3A14");
  await expect(page.getByRole("dialog", { name: dueSoonControl.title })).toBeVisible();
  await page.getByRole("dialog", { name: dueSoonControl.title }).getByRole("button", { name: "Next", exact: true }).click();
  await expect(page).toHaveURL("/controls?applicability=applicable&peek=control%3A12");

  // Opening Request evidence from the peek header menu hides the peek while the form drawer is open, then restores it on Cancel.
  await page.getByRole("dialog", { name: baseControl.title }).getByRole("button", { name: `Actions for ${baseControl.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Request evidence", exact: true }).click();
  const requestDrawer = page.getByRole("dialog", { name: "Request evidence" });
  await expect(requestDrawer).toBeVisible();
  await expect(page.getByRole("dialog", { name: baseControl.title })).toHaveCount(0);
  await requestDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("dialog", { name: baseControl.title })).toBeVisible();

  // Open full record pushes /controls/12; Back returns to the register with the peek open; Back again closes it.
  await page.getByRole("dialog", { name: baseControl.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL("/controls/12?from=applicability%3Dapplicable");
  await expect(page.getByRole("heading", { level: 1, name: baseControl.title })).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL("/controls?applicability=applicable&peek=control%3A12");
  await expect(page.getByRole("dialog", { name: baseControl.title })).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL("/controls?applicability=applicable");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("loads a directly linked peek outside the current page and rejects malformed peek IDs without requesting them", async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);
  const offPage: Control = { ...baseControl, id: "99", title: "Off-page backup drill" };
  const revisionReads: string[] = [];
  await page.route("**/api/controls/*/revisions*", (route) => {
    revisionReads.push(new URL(route.request().url()).pathname);
    return route.fulfill({ json: { access: operator, revisions: [offPage], nextBefore: null } });
  });

  await page.goto("/controls?peek=control%3A99");
  await expect(page.getByRole("dialog", { name: offPage.title })).toBeVisible();
  expect(revisionReads).toEqual(["/api/controls/99/revisions"]);

  await page.goto("/controls?peek=control%3Anot-a-number");
  await expect(page.getByRole("dialog", { name: "Control", exact: true })).toBeVisible();
  expect(revisionReads).toEqual(["/api/controls/99/revisions"]);
});

test("caps Search controls input and query parameter at TITLE_MAX characters", async ({ page }) => {
  await mockSession(page);
  const requests: URLSearchParams[] = [];
  await mockRegister(page, requests);

  await page.goto("/controls");
  const search = page.getByRole("searchbox", { name: "Search controls" });
  await expect(search).toBeVisible();

  const overlong = "a".repeat(TITLE_MAX + 20);
  const expected = "a".repeat(TITLE_MAX);
  await search.fill(overlong);

  await expect(search).toHaveValue(expected);
  await expect.poll(() => requests.at(-1)?.get("q")).toBe(expected);
});

test("Search controls reads the register once when typing settles, not once per keystroke", async ({ page }) => {
  await mockSession(page);
  const requests: URLSearchParams[] = [];
  await mockRegister(page, requests);

  await page.goto("/controls");
  const search = page.getByRole("searchbox", { name: "Search controls" });
  await expect(search).toBeVisible();

  // Six keystrokes in one task, faster than any person types.
  await search.evaluate((input: HTMLInputElement) => {
    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
    for (const text of ["a", "ac", "acc", "acce", "acces", "access"]) {
      setValue.call(input, text);
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }
  });
  await expect(search).toHaveValue("access");
  await expect.poll(() => requests.at(-1)?.get("q")).toBe("access");
  expect(requests.filter((request) => request.has("q")).map((request) => request.get("q"))).toEqual(["access"]);
});

test("a control peek stops growing with the window at the wide-panel cap of 760 px", async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);
  await page.route("**/api/controls/*/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [baseControl], nextBefore: null } }));

  const widths: number[] = [];
  for (const width of [1728, 2560]) {
    await page.setViewportSize({ width, height: 1000 });
    await page.goto("/controls?peek=control%3A12");
    const peek = page.getByRole("dialog", { name: baseControl.title });
    await expect(peek).toBeVisible();
    await waitForFiniteAnimations(page);
    widths.push((await peek.boundingBox())?.width ?? 0);
  }
  const cap = await widePanelCap(page);
  expect(cap).toBe(760);
  expect(widths[0]).toBeCloseTo(cap, 0);
  expect(widths[1]).toBeCloseTo(cap, 0);
});
