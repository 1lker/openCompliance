import { expect, test, type Page } from "@playwright/test";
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
  await page.route("**/api/overview*", (route) => {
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

/** An internal member who holds one preset, as the session serves them. */
const holder = (
  preset: NonNullable<WorkspaceAccess["presets"]>[number],
  capabilities: NonNullable<WorkspaceAccess["capabilities"]>,
): WorkspaceAccess => ({ ...operator, presets: [preset], capabilities });

/** Views a member may not open, each with the API its screen reads; one entry per kind of member. */
const refusals: { who: string; access: WorkspaceAccess; start: string; views: [path: string, reads: RegExp][] }[] = [
  {
    who: "a reviewer", access: reviewer, start: "/my-work", views: [
      ["/evidence?section=documents", /\/api\/documents/],
      ["/risk-register", /\/api\/program\/risks/],
      ["/trust-center", /\/api\/trust-center/],
      ["/github", /\/api\/connectors/],
      ["/settings/members", /\/api\/members/],
    ],
  },
  {
    who: "a tester", access: tester, start: "/my-work", views: [
      ["/vendors", /\/api\/vendors/],
      ["/controls", /\/api\/controls/],
      ["/settings/members", /\/api\/members/],
    ],
  },
  {
    who: "a participant", access: participant, start: "/my-work", views: [
      ["/vendors", /\/api\/vendors/],
      ["/github", /\/api\/connectors/],
      ["/connectors", /\/api\/(?:connectors|email-domains|websites|people-joins)/],
      ["/settings/api-tokens", /\/api\/api-tokens/],
    ],
  },
  {
    who: "a compliance manager", start: "/", access: holder("compliance_manager", [
      { capability: "program_management", reach: "workspace" },
      { capability: "contribution", reach: "workspace" },
      { capability: "approval", reach: "workspace" },
    ]), views: [
      ["/connectors", /\/api\/(?:connectors|email-domains|websites|people-joins)/],
      ["/settings/api-tokens", /\/api\/api-tokens/],
    ],
  },
  {
    who: "a control owner", start: "/", access: holder("control_owner", [{ capability: "contribution", reach: "own_controls" }]), views: [
      ["/connectors", /\/api\/(?:connectors|email-domains|websites|people-joins)/],
      ["/settings/members", /\/api\/members/],
    ],
  },
  {
    who: "a contributor", start: "/my-work", access: holder("contributor", [{ capability: "contribution", reach: "assigned_work" }]), views: [
      ["/connectors", /\/api\/(?:connectors|email-domains|websites|people-joins)/],
      ["/settings/members", /\/api\/members/],
    ],
  },
  {
    who: "an administrator", start: "/my-work", access: holder("administrator", [
      { capability: "workspace_administration", reach: "workspace" },
      { capability: "test_settings", reach: "workspace" },
    ]), views: [["/trust-center", /\/api\/trust-center/]],
  },
];

test.describe("a view outside the member's role stays closed", () => {
  for (const { who, access, start, views } of refusals) {
    test(`${who} is refused, offered the way back, and nothing of the view is read`, async ({ page }) => {
      await routeWorkspace(page, access);
      const requested: string[] = [];
      page.on("request", (request) => requested.push(new URL(request.url()).pathname));
      for (const [path, reads] of views) {
        requested.length = 0;
        await page.goto(path);
        const denied = deniedState(page);
        await expect(denied, path).toBeVisible();
        await expect(denied.getByRole("link"), path).toHaveAttribute("href", start);
        await expect(page).toHaveURL(path);
        expect(requested.filter((pathname) => reads.test(pathname)), path).toEqual([]);
      }
      await deniedState(page).getByRole("link").click();
      await expect(page).toHaveURL(start);
    });
  }
});
