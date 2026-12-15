import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { releasedTeam } from "./support/auditTeam";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
import { person } from "./support/people";

const reviewer: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "daniel-okafor",
  role: "reviewer",
};

const tester: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "lena-fischer",
  role: "tester",
};

const controlOwner: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "nina-patel",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const contributor: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "elena-vargas",
  role: "operator",
  presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};

const priya = person(operator.memberId, "Priya Shah");

const singleEngagement = {
  id: "eng-1",
  workspaceId: operator.workspaceId,
  title: "FY2026 SOC 2 Type II",
  ...releasedTeam,
  assuranceType: "soc2_type2" as const,
  periodFrom: "2026-01-01",
  periodUntil: "2026-12-31",
  periodState: "in_progress" as const,
  accessStartsOn: "2026-11-01",
  accessEndsOn: "2027-03-31",
  auditorFirm: "Halden & Partners LLP",
  frameworkPack: { origin: "shipped" as const, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security" },
  createdByMemberId: operator.memberId,
  createdBy: priya,
  createdAt: "2026-11-01T09:00:00Z",
  revokedAt: null,
  revokedByMemberId: null,
  activeReviewers: 1,
  removedReviewers: 0,
  reviewItems: 3,
  itemsToReview: 2,
  invitedByDisplayName: "Priya Shah",
};

const emptyMyWork = (access: WorkspaceAccess) => ({
  access,
  asOf: "2026-12-11T09:00:00Z",
  dueSoonDays: 7,
  groups: {
    overdue: { total: 0, items: [], nextCursor: null },
    dueSoon: { total: 0, items: [], nextCursor: null },
    upcoming: { total: 0, items: [], nextCursor: null },
    waiting: { total: 0, items: [], nextCursor: null },
    noDate: { total: 0, items: [], nextCursor: null },
  },
});

async function selectAuditsSection(page: Page, label: string) {
  await page
    .getByRole("navigation", { name: "Audits sections", exact: true })
    .getByRole("link", { name: label, exact: true })
    .click();
}

test(
  "single-engagement reviewer reaches Internal audits via Audits navigation while restricted sections stay denied",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    let externalFindingsRequested = false;

    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
    await page.route("**/api/my-work", (route) => route.fulfill({ json: emptyMyWork(reviewer) }));
    await page.route(/\/api\/audit-engagements(\?|$)/, (route) =>
      route.fulfill({ json: { access: reviewer, engagements: [singleEngagement], nextAfter: null } }),
    );
    await page.route("**/api/audit-engagements/eng-1", (route) =>
      route.fulfill({
        json: {
          access: reviewer,
          engagement: singleEngagement,
          selections: [],
          controls: [],
          policies: [],
          internalAudits: [],
          managementReviews: [],
          nonconformities: [],
          followUps: [],
        },
      }),
    );
    await page.route("**/api/audit-engagements/eng-1/team", (route) =>
      route.fulfill({ json: { access: reviewer, reviewers: [] } }),
    );
    await page.route("**/api/audit-engagements/eng-1/follow-ups*", (route) =>
      route.fulfill({ json: { access: reviewer, followUps: [], nextAfter: null } }),
    );
    await page.route("**/api/audit-engagements/eng-1/ledger*", (route) =>
      route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }),
    );
    await page.route(/\/api\/internal-audits(\?|$)/, (route) =>
      route.fulfill({ json: { access: reviewer, audits: [], total: 0, nextBefore: null } }),
    );
    await page.route(/\/api\/management-reviews(\?|$)/, (route) =>
      route.fulfill({ json: { access: reviewer, reviews: [], total: 0, nextBefore: null } }),
    );
    await page.route(/\/api\/nonconformities(\?|$)/, (route) =>
      route.fulfill({ json: { access: reviewer, nonconformities: [], total: 0, nextBefore: null } }),
    );
    await page.route(/\/api\/external-findings(\?|$)/, (route) => {
      externalFindingsRequested = true;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/audits");
    await expect(page).toHaveURL("/audits/engagements");

    // Reviewer with one engagement stays on the list inside Audits navigation instead of auto-opening the engagement.
    const engagementLink = page.getByRole("link", { name: singleEngagement.title, exact: true });
    await expect(engagementLink).toHaveAttribute("href", "/audits/engagements?engagement=eng-1");

    const compact = (page.viewportSize()?.width ?? 1440) < 1024;
    if (!compact) {
      const nav = page.getByRole("navigation", { name: "Audits sections", exact: true });
      await expect(nav.getByRole("link", { name: "Audit engagements", exact: true })).toHaveAttribute("aria-current", "page");
      await expect(nav.getByRole("link", { name: "Internal audits", exact: true })).toBeVisible();
      await expect(nav.getByRole("link", { name: "Management reviews", exact: true })).toBeVisible();
      await expect(nav.getByRole("link", { name: "Corrective actions", exact: true })).toBeVisible();
      await expect(nav.getByRole("link", { name: "External findings", exact: true })).toHaveCount(0);
      await expect(page.locator('nav[aria-label="Page location"] a[href="/audits"]')).toHaveCount(0);
    }

    // Reviewer navigates to Internal audits, Management reviews, and Corrective actions through Audits navigation.
    await selectAuditsSection(page, "Internal audits");
    await expect(page).toHaveURL("/audits/internal");
    await expect(page.getByRole("radiogroup", { name: "Internal audit sections" })).toHaveCount(0);

    await selectAuditsSection(page, "Management reviews");
    await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("reviews");

    await selectAuditsSection(page, "Corrective actions");
    await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("corrective-actions");

    // Opening the single engagement updates the URL, and clicking Audit engagements in the breadcrumb returns to the list.
    await selectAuditsSection(page, "Audit engagements");
    await expect(page).toHaveURL("/audits/engagements");
    await page.getByRole("link", { name: singleEngagement.title, exact: true }).click();
    await expect(page).toHaveURL("/audits/engagements?engagement=eng-1");
    await expect(page.locator('nav[aria-label="Audit engagement navigation"] a[href="/audits"]')).toHaveCount(0);

    await page
      .getByRole("navigation", { name: "Audit engagement navigation", exact: true })
      .getByRole("link", { name: "Audit engagements", exact: true })
      .click();
    await expect(page).toHaveURL("/audits/engagements");
    await expect(page.getByRole("link", { name: singleEngagement.title, exact: true })).toBeVisible();

    // Direct access to External findings stays denied for Reviewer without calling the API.
    await page.goto("/audits/findings");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    expect(externalFindingsRequested).toBe(false);

    // A role without Internal audits access (Tester) lands on External findings with no Audits sidebar and cannot open /audits/internal.
    let internalAuditsRequested = false;
    let nonconformitiesRequested = false;
    await page.unroute("**/api/session");
    await page.route("**/api/session", (route) => route.fulfill({ json: tester }));
    await page.unroute(/\/api\/external-findings(\?|$)/);
    await page.route(/\/api\/external-findings(\?|$)/, (route) =>
      route.fulfill({ json: { access: tester, findings: [], nextAfter: null } }),
    );
    await page.unroute(/\/api\/internal-audits(\?|$)/);
    await page.route(/\/api\/internal-audits(\?|$)/, (route) => {
      internalAuditsRequested = true;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.unroute(/\/api\/nonconformities(\?|$)/);
    await page.route(/\/api\/nonconformities(\?|$)/, (route) => {
      nonconformitiesRequested = true;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/audits");
    await expect(page).toHaveURL("/audits/findings");
    await expect(page.getByRole("navigation", { name: "Audits sections", exact: true })).toHaveCount(0);
    await expect(page.locator('nav[aria-label="Page location"] a[href="/audits"]')).toHaveCount(0);

    await page.goto("/audits/internal");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    expect(internalAuditsRequested).toBe(false);
    expect(nonconformitiesRequested).toBe(false);
  },
);

test("AreaNav renders Tab-reachable links with aria-current=page and Program / Privacy breadcrumbs", async ({ page }) => {
  await mockOperatorWorkspace(page);

  await page.goto("/privacy/requests");
  const privacyNav = page.getByRole("navigation", { name: "Privacy sections", exact: true });
  const dsrLink = privacyNav.getByRole("link", { name: "Data subject requests", exact: true });
  const ropaLink = privacyNav.getByRole("link", { name: "Processing activities", exact: true });
  await expect(dsrLink).toHaveAttribute("aria-current", "page");
  await expect(ropaLink).not.toHaveAttribute("tabindex", "-1");
  const trail = page.getByRole("navigation", { name: "Page location", exact: true });
  await expect(trail.getByRole("listitem")).toContainText(["Program", "Privacy"]);
  await expect(trail.getByRole("link", { name: "Privacy", exact: true })).toHaveAttribute("href", "/privacy");

  await dsrLink.focus();
  await page.keyboard.press("Tab");
  await expect(ropaLink).toBeFocused();

  await page.goto("/evidence");
  const evidenceNav = page.getByRole("navigation", { name: "Evidence sections", exact: true });
  const checksLink = evidenceNav.getByRole("link", { name: "Checks", exact: true });
  const docsLink = evidenceNav.getByRole("link", { name: "Documents", exact: true });
  await expect(checksLink).toHaveAttribute("aria-current", "page");
  await expect(docsLink).not.toHaveAttribute("tabindex", "-1");

  await checksLink.focus();
  await page.keyboard.press("Tab");
  await expect(docsLink).toBeFocused();
});

test("area tabs stay on one row and scroll sideways, keeping the current tab in view", { tag: "@narrow" }, async ({ page }) => {
  await mockOperatorWorkspace(page);
  await page.setViewportSize({ width: 320, height: 700 });

  await page.goto("/privacy/requests");
  const privacyNav = page.getByRole("navigation", { name: "Privacy sections", exact: true });
  const links = privacyNav.getByRole("link");
  await expect(links).toHaveCount(2);
  const row = await links.evaluateAll((anchors) => {
    const strip = anchors[0]?.closest("ul");
    return {
      tops: [...new Set(anchors.map((anchor) => Math.round(anchor.getBoundingClientRect().top)))],
      scrolls: strip ? strip.scrollWidth > strip.clientWidth : false,
      pageOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    };
  });
  expect(row).toEqual({ tops: [expect.any(Number)], scrolls: true, pageOverflow: 0 });

  const currentLink = privacyNav.locator('a[aria-current="page"]');
  const clippedBy = () => currentLink.evaluate((anchor) => {
    const strip = anchor.closest("ul")?.getBoundingClientRect();
    const link = anchor.getBoundingClientRect();
    return strip ? Math.round(Math.max(strip.left - link.left, link.right - strip.right, 0)) : -1;
  });

  // A page opened on the second tab shows that tab whole.
  await page.goto("/privacy/processing-activities");
  await expect(currentLink).toHaveText("Processing activities");
  await expect.poll(clippedBy).toBe(0);

  // So does a route change to it from the first tab; the click skips the scroll Playwright would add.
  await page.goto("/privacy/requests");
  await expect(currentLink).toHaveText("Data subject requests");
  await privacyNav.getByRole("link", { name: "Processing activities", exact: true }).evaluate((anchor) => (anchor as HTMLElement).click());
  await expect(currentLink).toHaveText("Processing activities");
  await expect.poll(clippedBy).toBe(0);
});

test("under forced colors the current area tab keeps its underline as a border", async ({ page }) => {
  await page.emulateMedia({ forcedColors: "active" });
  await mockOperatorWorkspace(page);

  await page.goto("/privacy/requests");
  const privacyNav = page.getByRole("navigation", { name: "Privacy sections", exact: true });
  const underlineOf = (selector: string) =>
    privacyNav.locator(selector).evaluate((anchor) => {
      const { borderBottomStyle, borderBottomWidth } = getComputedStyle(anchor, "::after");
      return `${borderBottomWidth} ${borderBottomStyle}`;
    });
  await expect(privacyNav.locator('a[aria-current="page"]')).toHaveText("Data subject requests");
  expect(await underlineOf('a[aria-current="page"]')).toBe("2px solid");
  expect(await underlineOf('a:not([aria-current="page"])')).toMatch(/^0px /);
});

test("control owner and contributor without program management see Corrective actions and the access reviews they review", async ({ page }) => {
  for (const member of [controlOwner, contributor]) {
    const forbiddenHits: string[] = [];
    let nonconformitiesRequests = 0;

    await page.unrouteAll({ behavior: "ignoreErrors" });
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: member }));
    await page.route("**/api/my-work", (route) => route.fulfill({ json: emptyMyWork(member) }));
    await page.route(/\/api\/nonconformities(?:\?|$)/, (route) => {
      nonconformitiesRequests += 1;
      return route.fulfill({ json: { access: member, nonconformities: [], total: 0, nextBefore: null } });
    });
    await page.route(/\/api\/access-reviews(?:\?|$)/, (route) => route.fulfill({ json: { access: member, reviews: [], nextBefore: null } }));
    for (const pattern of [
      /\/api\/internal-audits(?:\?|$|\/)/,
      /\/api\/management-reviews(?:\?|$|\/)/,
      /\/api\/governance\/cadence(?:\?|$)/,
      /\/api\/audit-engagements(?:\?|$|\/)/,
      /\/api\/external-findings(?:\?|$|\/)/,
    ]) {
      await page.route(pattern, (route) => {
        forbiddenHits.push(new URL(route.request().url()).pathname);
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      });
    }

    await page.goto("/audits");
    await expect(page).toHaveURL("/audits/internal");
    // An internal member may be asked to review access, so Access reviews sits beside Corrective actions.
    const sections = page.getByRole("navigation", { name: "Audits sections", exact: true });
    await expect(page.getByRole("heading", { level: 1, name: "Audits", exact: true })).toBeVisible();
    await expect(sections.getByRole("link")).toHaveText(["Corrective actions", "Access reviews"]);
    await expect(sections.getByRole("link", { name: "Corrective actions", exact: true })).toHaveAttribute("aria-current", "page");
    await expect(page.locator('nav[aria-label="Page location"] a[href="/audits"]')).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Record nonconformity", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More internal audit actions", exact: true })).toHaveCount(0);
    await expect.poll(() => nonconformitiesRequests).toBeGreaterThan(0);

    // Querying another governance section still stays on Corrective actions without calling program-management endpoints.
    await page.goto("/audits/internal?section=reviews");
    await expect(sections.getByRole("link", { name: "Corrective actions", exact: true })).toHaveAttribute("aria-current", "page");

    await page.goto("/audits/access-reviews");
    await expect(sections.getByRole("link", { name: "Access reviews", exact: true })).toHaveAttribute("aria-current", "page");
    await expect(page.getByRole("heading", { name: "No open access reviews", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Start review", exact: true })).toHaveCount(0);

    await page.goto("/audits/engagements");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();

    await page.goto("/audits/findings");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();

    expect(forbiddenHits).toEqual([]);
  }
});
