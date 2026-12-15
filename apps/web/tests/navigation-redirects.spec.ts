import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
import { person } from "./support/people";
import { mockReadiness } from "./support/readiness";

type PackSummary = components["schemas"]["PackSummary"];
type StatementHeader = components["schemas"]["StatementHeader"];
type StatementEntry = components["schemas"]["StatementEntry"];

const reviewer: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "daniel-okafor",
  role: "reviewer",
};

const participant: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "nina-chen",
  role: "participant",
};

const soc2Active: PackSummary = {
  origin: "shipped",
  framework: "aicpa-soc2-security",
  edition: "2017",
  name: "SOC 2 Security",
  sourceNote: "Identifiers only.",
  licenceNote: "Paraphrased titles.",
  requirementCount: 33,
  mappedRequirementCount: 0,
  active: true,
  activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-03T09:00:00Z" },
  recorded: null,
};

const isoInactive: PackSummary = {
  origin: "shipped",
  framework: "iso-iec-27001",
  edition: "2022",
  name: "ISO/IEC 27001",
  sourceNote: "Identifiers only.",
  licenceNote: "Paraphrased titles.",
  requirementCount: 100,
  mappedRequirementCount: 0,
  active: false,
  activation: null,
  recorded: null,
};

const statement: StatementHeader = {
  id: "48",
  title: "FY2026 applicability statement",
  entryCount: 1,
  createdAt: "2026-12-02T10:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
};

const statementEntry: StatementEntry = {
  controlId: "93",
  controlRevision: 1,
  controlTitle: "Production change review",
  controlScope: "Production services",
  applicability: "applicable",
  controlApplicabilityRationale: null,
  rationale: null,
  implementationStatus: null,
};

const LEGACY_REDIRECT_CASES: readonly { from: string; toPath: string; expectedParams?: Record<string, string> }[] = [
  { from: "/setup-check", toPath: "/settings/workspace", expectedParams: { section: "server-health" } },
  { from: "/members", toPath: "/settings/members" },
  { from: "/tokens", toPath: "/settings/api-tokens" },
  { from: "/notifications?status=failed&after=10", toPath: "/settings/notifications", expectedParams: { status: "failed", after: "10" } },
  { from: "/program-scope?show=all&entry=5", toPath: "/settings/program-scope", expectedParams: { show: "all", entry: "5" } },
  { from: "/evidence-retention?tab=holds", toPath: "/settings/evidence-retention", expectedParams: { tab: "holds" } },
  { from: "/activity?q=login", toPath: "/settings/activity", expectedParams: { q: "login" } },
  { from: "/migrations?import=7", toPath: "/settings/import", expectedParams: { import: "7" } },
  { from: "/connector-coverage?connector=github", toPath: "/connectors/coverage", expectedParams: { connector: "github" } },
  { from: "/prowler-scans?page=2", toPath: "/connectors/prowler-scans", expectedParams: { page: "2" } },
  { from: "/prowler-scans/42?verdict=fail", toPath: "/connectors/prowler-scans/42", expectedParams: { verdict: "fail" } },
  { from: "/data-subject-requests?q=ada", toPath: "/privacy/requests", expectedParams: { q: "ada" } },
  { from: "/processing-activities?role=controller", toPath: "/privacy/processing-activities", expectedParams: { role: "controller" } },
  { from: "/processing-activities/7?tab=details", toPath: "/privacy/processing-activities/7", expectedParams: { tab: "details" } },
  { from: "/audit-engagements?engagement=eng-1", toPath: "/audits/engagements", expectedParams: { engagement: "eng-1" } },
  { from: "/internal-audits?section=reviews", toPath: "/audits/internal", expectedParams: { section: "reviews" } },
  { from: "/external-findings?status=open", toPath: "/audits/findings", expectedParams: { status: "open" } },
  {
    from: "/iso-27001?section=soa&domain=A.5",
    toPath: "/frameworks",
    expectedParams: { pack: "shipped/iso-iec-27001/2022", section: "soa", domain: "A.5" },
  },
];

async function mockSignedOut(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

test("every legacy path and ?view= query redirects cleanly with replace: true and preserves parameters", async ({ page }) => {
  await mockSignedOut(page);

  for (const item of LEGACY_REDIRECT_CASES) {
    await page.goto(item.from, { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
    const landed = new URL(page.url());
    expect(landed.pathname, `${item.from} -> ${item.toPath}`).toBe(item.toPath);
    for (const [key, value] of Object.entries(item.expectedParams ?? {})) {
      expect(landed.searchParams.get(key), `${item.from} preserves ${key}`).toBe(value);
    }
  }

  // Legacy #hash preservation on redirect.
  await page.goto("/members#section", { waitUntil: "domcontentloaded" });
  await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
  const hashed = new URL(page.url());
  expect(hashed.pathname).toBe("/settings/members");
  expect(hashed.hash).toBe("#section");

  // Legacy /?view=... query redirects also land on canonical paths with params intact.
  const legacyViewCases: readonly { from: string; toPath: string; params?: Record<string, string> }[] = [
    { from: "/?view=members", toPath: "/settings/members" },
    { from: "/?view=setup-check", toPath: "/settings/workspace", params: { section: "server-health" } },
    { from: "/?view=connector-coverage&connector=aws", toPath: "/connectors/coverage", params: { connector: "aws" } },
    { from: "/?view=engagements&engagement=eng-1", toPath: "/audits/engagements", params: { engagement: "eng-1" } },
    {
      from: "/?view=iso27001-isms&section=risks",
      toPath: "/frameworks",
      params: { pack: "shipped/iso-iec-27001/2022", section: "risks" },
    },
  ];
  for (const item of legacyViewCases) {
    await page.goto(item.from, { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
    const landed = new URL(page.url());
    expect(landed.pathname, item.from).toBe(item.toPath);
    for (const [key, value] of Object.entries(item.params ?? {})) {
      expect(landed.searchParams.get(key), `${item.from} preserves ${key}`).toBe(value);
    }
  }
});

test("legacy redirects use replace: true so Browser Back unwinds without bouncing into a loop", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);
  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Active, isoInactive] } }),
  );
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements: [statement], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statement, entries: [statementEntry], nextBefore: null } }),
  );
  await page.route("**/api/retention/overview", (route) =>
    route.fulfill({
      json: {
        access: operator,
        canConfigureRetention: true,
        canManageLegalHolds: true,
        rules: [],
        activeHoldCount: 0,
        tombstoneCount: 0,
        lastRun: null,
      },
    }),
  );

  await page.goto("/controls");
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();

  await page.goto("/members");
  await expect(page).toHaveURL(/\/settings\/members$/);
  await expect(page.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();

  // Signed-in /applicability-statements redirects with replace: true to Frameworks' top-level Applicability statements tab and preserves `statement` and #hash.
  await page.goto("/applicability-statements?statement=48#statement-7");
  await expect.poll(() => new URL(page.url()).pathname).toBe("/frameworks");
  const landed = new URL(page.url());
  expect(landed.searchParams.get("pack")).toBeNull();
  expect(landed.searchParams.get("tab")).toBe("applicability");
  expect(landed.searchParams.get("statement")).toBe("48");
  expect(landed.hash).toBe("#statement-7");
  await expect(page.getByRole("heading", { level: 1, name: statement.title, exact: true })).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);

  // A legacy peek link keeps `peek` and arrives with that statement open beside the tab's list.
  await page.goto("/applicability-statements?peek=statement%3A48");
  await expect.poll(() => new URL(page.url()).pathname).toBe("/frameworks");
  const landedPeek = new URL(page.url());
  expect(landedPeek.searchParams.get("pack")).toBeNull();
  expect(landedPeek.searchParams.get("tab")).toBe("applicability");
  expect(landedPeek.searchParams.get("peek")).toBe("statement:48");
  await expect(page.getByRole("dialog", { name: statement.title })).toBeVisible();
});

test("the old applicability statements address moves to the Frameworks tab without waiting for the framework read", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);
  // The framework list fails: the redirect does not depend on it, so the reader still lands on the tab.
  await page.route("**/api/framework-packs", (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements: [statement], nextBefore: null } }),
  );
  await page.goto("/applicability-statements?q=FY2026");
  await expect.poll(() => new URL(page.url()).pathname).toBe("/frameworks");
  const landed = new URL(page.url());
  expect(landed.searchParams.get("tab")).toBe("applicability");
  expect(landed.searchParams.get("q")).toBe("FY2026");
  await expect(page.getByRole("heading", { level: 1, name: "Frameworks", exact: true })).toBeVisible();
});

test("cold-loading moved legacy paths reads /api/session once without Page not found flash and SPA-intercepts legacy links", async ({ page }) => {
  let sessionReads = 0;
  await page.addInitScript(() => {
    const win = window as unknown as { __notFoundSeen?: boolean };
    win.__notFoundSeen = false;
    const scan = () => {
      if (document.body?.innerText.includes("Page not found")) {
        win.__notFoundSeen = true;
      }
    };
    const observer = new MutationObserver(scan);
    if (document.documentElement) {
      observer.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
    }
  });

  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Active, { ...isoInactive, active: true }] } }),
  );
  await page.route("**/api/data-subject-requests/203*", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.route("**/api/processing-activities/7*", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );

  for (const [legacyUrl, expectedPath, expectedParam] of [
    ["/data-subject-requests?request=203", "/privacy/requests", ["request", "203"]],
    ["/members", "/settings/members", null],
    ["/tokens", "/settings/api-tokens", null],
    ["/audit-engagements", "/audits/engagements", null],
    ["/iso-27001?section=soa", "/frameworks", ["section", "soa"]],
  ] as const) {
    sessionReads = 0;
    await page.goto(legacyUrl);
    await expect.poll(() => new URL(page.url()).pathname).toBe(expectedPath);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    if (expectedParam) {
      expect(new URL(page.url()).searchParams.get(expectedParam[0])).toBe(expectedParam[1]);
    }
    const sawNotFound = await page.evaluate(() => Boolean((window as unknown as { __notFoundSeen?: boolean }).__notFoundSeen));
    expect(sawNotFound, `${legacyUrl} must never flash Page not found`).toBe(false);
    expect(sessionReads, `${legacyUrl} must read /api/session once`).toBe(1);
  }

  // SPA click interception handles legacy links (including /processing-activities/<id>) without full document reload.
  await page.evaluate(() => {
    (window as unknown as { __spaMarker?: string }).__spaMarker = "alive";
    const anchor = document.createElement("a");
    anchor.id = "legacy-spa-link";
    anchor.href = "/processing-activities/7?tab=details";
    anchor.textContent = "Legacy processing activity";
    (document.querySelector("main") ?? document.body).prepend(anchor);
  });
  await page.locator("#legacy-spa-link").click();
  await expect.poll(() => new URL(page.url()).pathname).toBe("/privacy/processing-activities/7");
  expect(new URL(page.url()).searchParams.get("tab")).toBe("details");
  const spaMarker = await page.evaluate(() => (window as unknown as { __spaMarker?: string }).__spaMarker);
  expect(spaMarker).toBe("alive");
});

test("legacy redirects preserve role restrictions and make zero unauthorized API calls", async ({ page }) => {
  let activeAccess: WorkspaceAccess = reviewer;
  const unauthorizedCalls: string[] = [];

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        total: 0,
        passed: 0,
        failed: 0,
        insufficientEvidence: 0,
        tenantCount: 0,
        repositoryCount: 0,
        latestCheckedAt: null,
        recentChecks: [],
      },
    }),
  );
  await page.route(/\/api\/(members|api-tokens|migrations|workspace\/setup-check|audit-engagements)(?:\?|$)/, (route) => {
    unauthorizedCalls.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  // Reviewer visiting legacy Settings URLs lands on canonical /settings/* URLs and sees View unavailable.
  for (const [legacyPath, canonicalPath] of [
    ["/members", "/settings/members"],
    ["/tokens", "/settings/api-tokens"],
    ["/setup-check", "/settings/workspace\\?section=server-health"],
    ["/migrations", "/settings/import"],
  ] as const) {
    await page.goto(legacyPath);
    await expect(page).toHaveURL(new RegExp(`${canonicalPath.replace(/\//g, "\\/")}$`));
    await expect(page.getByRole("heading", { level: 2, name: "View unavailable", exact: true })).toBeVisible();
  }

  // Participant visiting legacy /audit-engagements lands on /audits/engagements and sees View unavailable.
  activeAccess = participant;
  await page.goto("/audit-engagements");
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await expect(page.getByRole("heading", { level: 2, name: "View unavailable", exact: true })).toBeVisible();

  expect(unauthorizedCalls).toEqual([]);
});
