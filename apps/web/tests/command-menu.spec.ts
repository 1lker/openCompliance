import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import { DEFAULT_ART33_CHECKLIST, DEFAULT_ART34_CHECKLIST, DEFAULT_SEVERITY_TIERS } from "../src/incidents/constants";
import { person } from "./support/people";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

async function openTrustCenter(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/trust-center$/, (route) => route.fulfill({
    json: {
      access: operator,
      documentStorageAvailable: true,
      settings: {
        slug: operator.workspaceId,
        publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
        title: "Trust Center",
        summary: null,
        subprocessorsEnabled: false,
        updatedAt: null,
        updatedBy: null,
      },
      documents: [],
      publishedCount: 0,
      withdrawnCount: 0,
      subprocessors: [],
    },
  }));
  await page.goto("/trust-center");
  await expect(page.getByRole("heading", { name: "Trust Center", level: 1 })).toBeVisible();
}

const control: Control = {
  id: "12",
  title: "Access reviews every quarter",
  objective: "Review who has access each quarter.",
  scope: "Production systems",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: person("priya-shah", "Priya Shah"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-12",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: "priya-shah",
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: "priya-shah",
  revisedAt: "2026-12-02T12:00:00Z",
};

test.describe("command menu", () => {
  test("opens with the shortcut, goes to the first matching page on Enter, and lists only pages the rail offers", async ({ page }) => {
    await openTrustCenter(page);
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav.getByRole("button", { name: "Search", exact: true })).toBeVisible();

    await page.keyboard.press("ControlOrMeta+k");
    const menu = page.getByRole("dialog", { name: "Search and go to" });
    await expect(menu).toBeVisible();
    const query = menu.getByRole("combobox", { name: "Search pages, records and commands" });
    await expect(query).toBeFocused();

    // An operator's rail has Controls; a page outside the rail (a connector's own screen) is not a command.
    await query.fill("github");
    await expect(menu.getByRole("option")).toHaveCount(0);

    await query.fill("contr");
    await expect(menu.getByRole("option", { name: /Controls/ })).toBeVisible();
    await page.keyboard.press("Enter");
    await expect(menu).toBeHidden();
    await expect(page).toHaveURL(/\/controls$/);
  });

  test("opens from the Search button, switches the theme, and closes with Escape back to the button", { tag: "@webkit" }, async ({ page }) => {
    await openTrustCenter(page);
    await expect(page.locator("html")).not.toHaveAttribute("data-theme");

    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    const search = nav.getByRole("button", { name: "Search", exact: true });
    await search.click();
    const menu = page.getByRole("dialog", { name: "Search and go to" });
    await menu.getByRole("combobox", { name: "Search pages, records and commands" }).fill("dark");
    await menu.getByRole("option", { name: /Dark theme/ }).click();
    await expect(menu).toBeHidden();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    expect(
      await page.evaluate(() => JSON.parse(window.localStorage.getItem("open-compliance.appearance") ?? "null")),
    ).toEqual({ mode: "dark", accent: "monochrome" });

    await search.click();
    await expect(menu).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(menu).toBeHidden();
    await expect(search).toBeFocused();
  });

  test("does not open over a modal dialog", async ({ page }) => {
    await openTrustCenter(page);
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await nav.getByRole("button", { name: "Operator" }).click();
    await page.getByRole("menuitem", { name: "About", exact: true }).click();
    const about = page.getByRole("dialog", { name: "About Open Compliance" });
    await expect(about).toBeVisible();

    await page.keyboard.press("ControlOrMeta+k");
    await expect(page.getByRole("dialog", { name: "Search and go to" })).toHaveCount(0);
    await expect(about).toBeVisible();
  });
});

test.describe("command menu on a narrow screen", () => {
  test.skip(({ viewport }) => (viewport?.width ?? 0) >= 640, "The navigation sheet exists below 640 px only.");

  test("opens from the navigation sheet's Search row and goes to the chosen page", { tag: "@narrow" }, async ({ page }) => {
    await openTrustCenter(page);
    await page.getByRole("navigation", { name: "Primary navigation" }).getByRole("button", { name: /More/ }).click();
    await page.getByRole("button", { name: "Search", exact: true }).click();
    const menu = page.getByRole("dialog", { name: "Search and go to" });
    await expect(menu).toBeVisible();
    await menu.getByRole("combobox", { name: "Search pages, records and commands" }).fill("controls");
    await menu.getByRole("option", { name: /Controls/ }).click();
    await expect(menu).toBeHidden();
    await expect(page).toHaveURL(/\/controls$/);
  });
});

test.describe("command menu on a tablet", () => {
  test.skip(({ viewport }) => {
    const width = viewport?.width ?? 0;
    return width < 640 || width >= 1024;
  }, "The navigation drawer exists from 640 to 1023 px only.");

  test("closes the navigation drawer it was opened from and goes to the chosen page", { tag: "@tablet" }, async ({ page }) => {
    await openTrustCenter(page);
    await page.getByRole("button", { name: "Open navigation" }).click();
    const drawerSearch = page.getByRole("button", { name: "Search", exact: true });
    await drawerSearch.click();
    const menu = page.getByRole("dialog", { name: "Search and go to" });
    await expect(menu).toBeVisible();
    await expect(drawerSearch).toBeHidden();
    await menu.getByRole("combobox", { name: "Search pages, records and commands" }).fill("controls");
    await page.keyboard.press("Enter");
    await expect(menu).toBeHidden();
    await expect(page).toHaveURL(/\/controls$/);
    await expect(page.getByRole("button", { name: "Search", exact: true })).toBeHidden();
  });

  test("finds records from two typed characters and opens a control's peek", async ({ page }) => {
    const searches: string[] = [];
    await page.route(/\/api\/controls(?:\?|$)/, (route) => {
      const q = new URL(route.request().url()).searchParams.get("q");
      if (q) searches.push(q);
      return route.fulfill({ json: { access: operator, controls: q?.includes("acc") ? [control] : [], nextBefore: null, hasMore: false } });
    });
    await openTrustCenter(page);

    await page.keyboard.press("ControlOrMeta+k");
    const menu = page.getByRole("dialog", { name: "Search and go to" });
    const query = menu.getByRole("combobox", { name: "Search pages, records and commands" });
    await query.fill("a");
    await expect(menu.getByRole("option", { name: /Access reviews every quarter/ })).toHaveCount(0);

    await query.fill("acc");
    const result = menu.getByRole("option", { name: /Access reviews every quarter/ });
    await expect(result).toBeVisible();
    expect(searches).not.toContain("a");
    await result.click();
    await expect(menu).toBeHidden();
    await expect(page).toHaveURL(/\/controls\?peek=control%3A12|\/controls\?peek=control:12/);
  });
});

async function openRecordSearch(page: Page) {
  const width = page.viewportSize()!.width;
  if (width < 640) {
    await page.getByRole("navigation", { name: "Primary navigation" }).getByRole("button", { name: /More/ }).click();
  } else if (width < 1024) {
    await page.getByRole("button", { name: "Open navigation" }).click();
  }
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Search and go to" })).toBeVisible();
}

test("record search ranks only matching visits and ignores evidence from another member", { tag: "@matrix" }, async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 500, json: {} }));
  await page.route("**/api/check-summaries*", (route) => {
    const search = new URL(route.request().url()).searchParams.get("search");
    const check = { repository: "sample", checkedAt: "2026-12-01T10:00:00Z", status: "passed" };
    return route.fulfill({ json: {
      access: search === "private" ? { ...operator, memberId: "other" } : operator,
      checks: [
        { ...check, id: "first", title: "Sample first" },
        { ...check, id: `second-${"b".repeat(64)}`, title: "Sample second" },
      ],
      nextCursor: null,
    } });
  });
  await openTrustCenter(page);
  await openRecordSearch(page);
  const menu = page.getByRole("dialog", { name: "Search and go to" });
  const query = menu.getByRole("combobox");
  await query.fill("private");
  await expect(menu.getByText("No page, record or command matches")).toBeVisible();
  await query.fill("sample");
  const options = menu.getByRole("option", { name: /Sample (first|second)/ });
  await expect(options.first()).toContainText("Sample first");
  await options.nth(1).click();
  await expect(page).toHaveURL(/check=second/);
  await expect(page.getByRole("heading", { name: "Evidence", level: 1 })).toBeVisible();
  await page.goto("/trust-center");
  await openRecordSearch(page);
  await query.fill("sample");
  await expect(options).toHaveCount(2);
  await expect(options.first()).toContainText("Sample second");
});

test("training visits do not promote unrelated people with the same ID", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 500, json: {} }));
  const counts = { assigned: 0, done: 0, overdue: 0 };
  await page.route("**/api/program/people?*", (route) => route.fulfill({ json: {
    access: operator, page: 1, pageSize: 20, total: 2,
    summary: { active: 2, excluded: 0, overduePolicies: 0, overdueTrainings: 0 },
    sections: { overdue: 0, inProgress: 0, complete: 0, nothingAssigned: 2, excluded: 0, left: 0 },
    people: ["Alex North", "Alex South"].map((displayName, index) => ({
      id: String(index + 1), displayName, source: "manual", memberRole: null, active: true,
      joinedOn: "2026-01-01", leftOn: null, email: null, department: null, groups: [], excludedReason: null,
      policies: counts, trainings: counts, screening: "unknown", screeningCompletedOn: null,
    })),
  } }));
  await openTrustCenter(page);
  await page.goto("/people?tab=trainings&peek=2");
  await expect(page.getByRole("heading", { name: "People", level: 1 })).toBeVisible();
  await page.goto("/trust-center");
  await expect(page.getByRole("heading", { name: "Trust Center", level: 1 })).toBeVisible();
  await openRecordSearch(page);
  await page.getByRole("dialog", { name: "Search and go to" }).getByRole("combobox").fill("Alex");
  const people = page.getByRole("option", { name: /Alex/ });
  await expect(people.first()).toContainText("Alex North");
  await people.nth(1).click();
  await expect(page).toHaveURL(/\/people\?.*peek=2/);
});

test("signing out clears recent records without clearing unrelated preferences", async ({ page }) => {
  await openTrustCenter(page);
  await page.evaluate(() => {
    localStorage.setItem("command-recent:previous", '["record:control:42"]');
    localStorage.setItem("other-preference", "keep");
  });
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await nav.getByRole("button", { name: "Operator" }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await expect.poll(() => page.evaluate(() => localStorage.getItem("command-recent:previous"))).toBeNull();
  expect(await page.evaluate(() => localStorage.getItem("other-preference"))).toBe("keep");
});

async function openInboxSearch(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/me/inbox*", (route) => route.fulfill({ json: { access, items: [], unread: 0 } }));
  await page.goto("/inbox");
  await expect(page.getByRole("heading", { name: "Inbox", level: 1 })).toBeVisible();
  await openRecordSearch(page);
  return page.getByRole("dialog", { name: "Search and go to" }).getByRole("combobox");
}

test("a reviewer searches shared checks and incidents without querying restricted registers", async ({ page }) => {
  const access = { ...operator, role: "reviewer" } satisfies WorkspaceAccess;
  const paths: string[] = [];
  const at = "2026-12-10T12:00:00Z";
  await page.route("**/api/**", (route) => {
    const url = new URL(route.request().url());
    if (url.search.includes("sample")) paths.push(url.pathname);
    if (url.pathname === "/api/check-summaries") return route.fulfill({ json: {
      access, checks: [{ id: "shared", title: "Sample shared", repository: "demo", checkedAt: at, status: "passed" }],
      nextCursor: null,
    } });
    if (url.pathname === "/api/incidents") return route.fulfill({ json: {
      access, asOf: at, total: 1, nextBefore: null,
      settings: { breachDueSoonHours: null, severityTiers: DEFAULT_SEVERITY_TIERS,
        art33Checklist: DEFAULT_ART33_CHECKLIST, art34Checklist: DEFAULT_ART34_CHECKLIST },
      summary: { totalIncidents: 1, openIncidents: 1, criticalOrHighOpen: 1, openBreaches: 0,
        breachDecisionPending: 0, breachesPastDeadline: 0, breachesDueSoon: 0, exerciseCount: 0 },
      incidents: [{
        id: "102", reference: "INC-0002", kind: "security", isExercise: false, title: "Sample incident",
        description: "Service outage", severity: "high", state: "open", csfFunction: "detect",
        detectedAt: at, reportedAt: at, containedAt: null, resolvedAt: null, closedAt: null,
        ownerMemberId: "omar", owner: person("omar", "Omar"), ownerActive: true,
        reporterMemberId: "omar", reporter: person("omar", "Omar"), affectedSystemsCount: 1,
        timelineCount: 1, openFollowUpCount: 0, engagementCount: 0, breach: null, createdAt: at, updatedAt: at,
      }],
    } });
    return route.fulfill({ status: 500, json: {} });
  });
  const query = await openInboxSearch(page, access);
  await query.fill("sample");
  await expect(page.getByRole("option", { name: /Sample shared/ })).toBeVisible();
  expect(paths.sort()).toEqual(["/api/check-summaries", "/api/incidents", "/api/vendors"]);
  await page.getByRole("option", { name: /Sample incident/ }).click();
  await expect(page).toHaveURL(/\/incidents\?peek=incident(?:%3A|:)102$/);
});

test("a tester can open assigned findings but cannot reuse another member's result", async ({ page }) => {
  const access = { ...operator, role: "tester" } satisfies WorkspaceAccess;
  await page.route("**/api/**", (route) => route.fulfill({ status: 500, json: {} }));
  await page.route("**/api/external-findings?*", (route) => {
    const other = new URL(route.request().url()).searchParams.get("q") === "foreign";
    return route.fulfill({ json: {
      access: other ? { ...access, memberId: "other" } : access, total: 1, nextAfter: null,
      findings: [{ id: "sample-1", title: "Sample finding", workspaceId: access.workspaceId, scope: "Example",
        createdByMemberId: "omar", testerMemberId: access.memberId, remediationOwnerMemberId: "omar",
        createdAt: "2026-12-01T10:00:00Z" }],
    } });
  });
  const query = await openInboxSearch(page, access);
  await query.fill("foreign");
  await expect(page.getByRole("dialog", { name: "Search and go to" }).getByText("No page, record or command matches")).toBeVisible();
  await query.fill("sample");
  await page.getByRole("option", { name: /Sample finding/ }).click();
  await expect(page).toHaveURL(/\/audits\/findings\?peek=sample-1$/);
});
