import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup, WorkKind } from "../src/my-work/transport";
import { routeChecks } from "./support/checkRoutes";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const reviewer = { workspaceId: "northwind", memberId: "marcus-lindqvist", role: "reviewer" } as const satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "amara-okafor", role: "tester" } as const satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } as const satisfies WorkspaceAccess;
const externalRoles = [reviewer, tester, participant] as const;

const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };
/** The kinds of work the API asks each role for; an internal member here holds every preset. */
const askedOf: Record<WorkspaceAccess["role"], WorkKind[]> = {
  operator: ["control_review", "evidence_request", "remediation_task", "exception_decision", "expired_exception", "vendor_review", "vendor_certificate", "failed_check", "insufficient_evidence", "policy_approval", "control_owner", "risk_owner", "connector_attention"],
  reviewer: ["engagement"],
  tester: ["finding"],
  participant: ["evidence_request", "policy_acknowledgement"],
};

function emptyQueue(access: WorkspaceAccess): MyWork {
  return {
    access,
    asOf: "2026-12-03T09:15:00Z",
    dueSoonDays: 7,
    asked: askedOf[access.role],
    groups: { overdue: emptyGroup, dueToday: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
  };
}

function overviewFor(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 6,
    passed: 6,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 1,
    latestCheckedAt: "2026-12-03T09:00:00Z",
    recentChecks: [],
  };
}

type Reads = { overview: number; myWork: number };

/** Answers every read a role's screens make; `signedIn` decides whether the session exists yet. */
async function routeWorkspace(page: Page, access: WorkspaceAccess, options: { signedIn?: boolean; oidc?: boolean } = {}) {
  const reads: Reads = { overview: 0, myWork: 0 };
  let signedIn = options.signedIn ?? true;
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", async (route) => {
    if (route.request().method() === "POST") {
      signedIn = true;
      await route.fulfill({ status: 204 });
      return;
    }
    await route.fulfill(signedIn ? { json: access } : { status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: options.oidc === true } }));
  await page.route("**/api/overview", (route) => {
    reads.overview += 1;
    return route.fulfill(signedIn ? { json: overviewFor(access) } : { status: 401, json: { error: "sign_in_required" } });
  });
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/my-work", (route) => {
    reads.myWork += 1;
    return route.fulfill({ json: emptyQueue(access) });
  });
  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access, engagements: [], nextAfter: null } }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/policy-acknowledgements*", (route) =>
    route.fulfill({ json: { access, assignments: [], nextBefore: null } }));
  return reads;
}

function deniedState(page: Page) {
  return page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) });
}

async function openNavigation(page: Page): Promise<Locator> {
  const rail = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(rail).toBeVisible();
  return rail;
}

test.describe("each role starts on its own work", () => {
  for (const access of externalRoles) {
    test(`a ${access.role} signing in with a code lands on My work without reading Overview`, async ({ page }) => {
      const reads = await routeWorkspace(page, access, { signedIn: false });
      await page.goto("/");
      await page.getByLabel(/^Sign-in link or code/i).fill("a".repeat(64));
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await expect(page).toHaveURL("/my-work");
      await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
      expect(reads.overview).toBe(0);
      await expect.poll(() => reads.myWork).toBeGreaterThan(0);
    });

  }

  test("an operator keeps landing on Home", { tag: "@narrow" }, async ({ page }) => {
    const reads = await routeWorkspace(page, operator);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
    await expect(page).toHaveURL("/");
    expect(reads.overview).toBeGreaterThan(0);
  });
});

test.describe("navigation per role", () => {
  for (const access of externalRoles) {
    test(`a ${access.role} has no rail entry for the controls view and a direct request for it is denied with a link home`, async ({ page }) => {
      await routeWorkspace(page, access);
      await page.goto("/my-work");
      const nav = await openNavigation(page);
      await expect(nav.getByRole("link", { name: "My work", exact: true })).toBeVisible();
      await expect(nav.getByRole("link", { name: "Controls", exact: true })).toHaveCount(0);

      await page.goto("/controls");
      const denied = page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) });
      await expect(denied).toBeVisible();
      await expect(denied.getByRole("link")).toHaveAttribute("href", "/my-work");
      await denied.getByRole("link").click();
      await expect(page).toHaveURL("/my-work");
      await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
    });
  }

  test("non-admin preset operators blocked from a settings view see the denied state with a link to their start screen", async ({ page }) => {
    const controlOwner: WorkspaceAccess = {
      workspaceId: "northwind",
      memberId: "omar-owner",
      role: "operator",
      presets: ["control_owner"],
      capabilities: [{ capability: "contribution", reach: "own_controls" }],
    };
    await routeWorkspace(page, controlOwner);
    await page.goto("/settings/members");
    await expect(page.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
    const denied = deniedState(page);
    await expect(denied).toBeVisible();
    await expect(denied.getByRole("link", { name: "Go to Home", exact: true })).toHaveAttribute("href", "/");

    const contributor: WorkspaceAccess = {
      workspaceId: "northwind",
      memberId: "nina-contributor",
      role: "operator",
      presets: ["contributor"],
      capabilities: [{ capability: "contribution", reach: "assigned_work" }],
    };
    await routeWorkspace(page, contributor);
    await page.goto("/settings/members");
    await expect(denied).toBeVisible();
    await expect(denied.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
  });
});
