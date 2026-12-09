import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  decodeGoogleAdminReceipt,
  decodeGoogleWorkspaceStatus,
  GOOGLE_ADMIN_RULE_VERSION,
  GOOGLE_SCOPES,
} from "../src/google-workspace/transport";
import type { NarrowedGoogleAdminRun } from "../src/google-workspace/types";
import { scanAccessibility } from "./support/accessibility";
import { contractProperties, googleLatestReply, googleStatusReply } from "./support/google-contract";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operatorAccess: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const customerId = "C0123abcd_customer_prod";
const priya = { id: "priya-shah", displayName: "Priya Shah" };

function observation(id: string, enrolled = true, enforced = true) {
  return {
    id,
    customerId,
    isAdmin: true,
    suspended: false,
    archived: false,
    isEnrolledIn2Sv: enrolled,
    isEnforcedIn2Sv: enforced,
  };
}

const roster = ["114509812345678901234", "114509812345678909999", "114509812345678905555"] as const;
const people: Record<string, { email: string; name: string }> = {
  [roster[0]]: { email: "priya.shah@northwind.example", name: "Priya Shah" },
  [roster[1]]: { email: "marcus.chen@northwind.example", name: "Marcus Chen" },
  [roster[2]]: { email: "lena.fischer@northwind.example", name: "Lena Fischer" },
  "114509812345678904001": { email: "it-helpdesk@northwind.example", name: "Jordan Alvarez" },
};

/** A scheduled collection where one administrator is enrolled but not enforced. */
const failedAdminRun: NarrowedGoogleAdminRun = {
  id: "77",
  recordedAt: "2026-12-04T06:00:00Z",
  checkId: "google-admin-2sv-77",
  receipt: {
    kind: "administrators",
    customerId,
    rosterUserIds: roster,
    coverage: "complete",
    coverageReasons: [],
    sourceErrors: { discovery: null, accounts: null },
    missingScopes: [],
    check: { ruleVersion: GOOGLE_ADMIN_RULE_VERSION, outcome: "failed" },
    enrollment: { satisfied: 3, total: 3 },
    enforcement: { satisfied: 2, total: 3 },
    suspendedUserIds: [],
    archivedUserIds: [],
    administrators: roster.map((userId) => ({ userId, superAdmin: true, delegated: false, viaGroup: false })),
    differences: [],
    observations: [observation(roster[0]), observation(roster[1]), observation(roster[2], true, false)],
  },
};

/** The run's receipt as the API sends it: no client-side `kind`. */
function wireRun(run: NarrowedGoogleAdminRun) {
  const { kind: _kind, ...receipt } = run.receipt;
  return { ...run, receipt };
}

const connected = {
  grant: { consentedAt: "2026-12-03T09:00:00Z", consentedBy: priya, grantedScopes: [...GOOGLE_SCOPES] },
  schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-12-05T06:00:00Z" },
  roster: {
    entries: roster.map((userId) => ({
      userId,
      ...people[userId],
      state: "expected",
      excludedRoles: null,
      decidedAt: "2026-12-03T09:05:00Z",
      decidedBy: priya,
      reason: "Confirmed super admin",
      decisions: [
        { decision: "added", reason: "Confirmed super admin", decidedBy: priya, decidedAt: "2026-12-03T09:05:00Z" },
      ],
    })),
    differences: [],
    seededAt: null,
    discoveredAt: "2026-12-04T06:00:00Z",
  },
};

async function expectZeroAxeViolations(page: Page) {
  const accessibility = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

function fact(page: Page, label: string) {
  return page.getByRole("region", { name: "Connection", exact: true })
    .locator("dt", { hasText: new RegExp(`^${label}$`) })
    .locator("xpath=following-sibling::dd[1]");
}

async function openScreen(
  page: Page,
  status: () => Record<string, unknown>,
  latest: () => Record<string, unknown> = () => googleLatestReply(null, "verified"),
) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/connectors/google-workspace/latest", (route) => route.fulfill({ json: latest() }));
  await page.route("**/api/connectors/google-workspace/status", (route) => route.fulfill({ json: status() }));
  await page.goto("/?view=google-workspace");
}

test.describe("Google Workspace scheduled collection contract", () => {
  test("status and administrator receipt mocks carry exactly the properties the API contract declares", () => {
    expect(Object.keys(googleStatusReply()).sort()).toEqual(contractProperties("GoogleWorkspaceStatus"));
    expect(Object.keys(wireRun(failedAdminRun).receipt).sort()).toEqual(contractProperties("GoogleAdminReceipt"));
    expect(decodeGoogleWorkspaceStatus(googleStatusReply(connected)).grant?.grantedScopes).toEqual([...GOOGLE_SCOPES]);

    // Enrollment and enforcement stay two facts: the decoder keeps both counts as sent.
    const decoded = decodeGoogleAdminReceipt(wireRun(failedAdminRun).receipt);
    expect(decoded.enrollment).toEqual({ satisfied: 3, total: 3 });
    expect(decoded.enforcement).toEqual({ satisfied: 2, total: 3 });

    // A passing check with partial coverage, a scope wider than the read-only ones, or a token
    // field are refused.
    expect(() =>
      decodeGoogleAdminReceipt({
        ...wireRun(failedAdminRun).receipt,
        coverage: "partial",
        check: { ruleVersion: GOOGLE_ADMIN_RULE_VERSION, outcome: "passed" },
      }),
    ).toThrow();
    expect(() =>
      decodeGoogleWorkspaceStatus(
        googleStatusReply({ requestedScopes: ["https://www.googleapis.com/auth/admin.directory.user"] }),
      ),
    ).toThrow();
    expect(() =>
      decodeGoogleWorkspaceStatus(
        googleStatusReply({ grant: { ...connected.grant, refreshToken: "1//secret" } }),
      ),
    ).toThrow();
  });
});

test.describe("Google Workspace scheduled collection screen", () => {
  test("connects through a consent form that names the encrypted refresh token and the exact scopes, then schedules", { tag: "@narrow" }, async ({
    page,
  }) => {
    let status = googleStatusReply();
    let startCalls = 0;
    const scheduleBodies: unknown[] = [];
    await page.route("**/api/connectors/google-workspace/start", (route) => {
      startCalls += 1;
      return route.fulfill({ status: 502, json: { error: "google_unavailable" } });
    });
    await page.route("**/api/connectors/google-workspace/schedule", (route) => {
      scheduleBodies.push(route.request().postDataJSON());
      expect(route.request().method()).toBe("PUT");
      status = googleStatusReply({ ...connected });
      return route.fulfill({ json: status });
    });
    await openScreen(page, () => status);

    const header = pageHeader(page);
    const access = page.getByRole("region", { name: "Access", exact: true });
    await expect(access.getByText("No token stored", { exact: true })).toBeVisible();
    await expect(access.getByText(/keeps an encrypted refresh token/)).toBeVisible();
    await expect(page.getByText(/keeps no Google access token/)).toHaveCount(0);
    await expect(access.getByRole("heading", { name: "Schedule" })).toHaveCount(0);

    await header.getByRole("button", { name: "Connect Google Workspace", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Connect Google Workspace", exact: true });
    await expect(drawer).toBeVisible();
    await expect(drawer.getByText(/keeps an encrypted refresh token/)).toBeVisible();
    for (const scope of GOOGLE_SCOPES) {
      await expect(drawer.getByText(scope, { exact: true })).toBeVisible();
    }
    await expectZeroAxeViolations(page);
    await drawer.getByRole("button", { name: "Continue to Google", exact: true }).click();
    expect(startCalls).toBe(1);
    await expect(drawer.getByRole("alert")).toContainText("Google could not be reached");
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(drawer).toBeHidden();

    // A stored grant: the schedule can be enabled from the page header, and reads in the facts strip.
    status = googleStatusReply({ grant: connected.grant, roster: connected.roster });
    await page.reload();
    await expect(access.getByText("Priya Shah", { exact: true })).toBeVisible();
    await expect(fact(page, "Schedule")).toHaveText("Off");
    await expect(header.getByRole("button", { name: "Run now", exact: true })).toBeVisible();
    await header.getByRole("button", { name: "Enable schedule", exact: true }).click();
    const scheduleDrawer = page.getByRole("dialog", { name: "Enable schedule", exact: true });
    await scheduleDrawer.getByRole("button", { name: "Enable schedule", exact: true }).click();
    await expect(scheduleDrawer).toBeHidden();
    expect(scheduleBodies).toEqual([{ enabled: true, intervalHours: 24 }]);
    await expect(fact(page, "Schedule")).toHaveText("Every 24 hours");
    await expect(header.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
    await expect(notifications(page).getByText("Schedule saved.", { exact: true })).toBeVisible();
    await dismissToasts(page);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("lists roster differences, keeps coverage partial and records an accept or exclude decision with a reason", { tag: "@narrow" }, async ({
    page,
  }) => {
    const newcomer = "114509812345678904001";
    let status = googleStatusReply({
      ...connected,
      roster: {
        ...connected.roster,
        differences: [
          {
            userId: newcomer,
            ...people[newcomer],
            kind: "new",
            administrator: { userId: newcomer, superAdmin: false, delegated: true, viaGroup: true },
            exclusion: null,
            cause: "became_administrator",
            decisions: [],
          },
        ],
      },
    });
    const partialRun = {
      ...wireRun(failedAdminRun),
      receipt: {
        ...wireRun(failedAdminRun).receipt,
        coverage: "partial",
        coverageReasons: ["unconfirmed_roster"],
        check: { ruleVersion: GOOGLE_ADMIN_RULE_VERSION, outcome: "insufficient_evidence" },
        differences: [{ userId: newcomer, kind: "new" }],
      },
    };
    const decisions: unknown[] = [];
    await page.route(`**/api/connectors/google-workspace/roster/${newcomer}`, (route) => {
      decisions.push(route.request().postDataJSON());
      // The first save arrives after Google reported a direct role as well: the roles shown are stale.
      if (decisions.length === 1) {
        status = googleStatusReply({
          ...connected,
          roster: {
            ...connected.roster,
            differences: [
              {
                userId: newcomer,
                ...people[newcomer],
                kind: "new",
                administrator: { userId: newcomer, superAdmin: true, delegated: true, viaGroup: true },
                exclusion: null,
                cause: "became_administrator",
                decisions: [],
              },
            ],
          },
        });
        return route.fulfill({ status: 409, json: { error: "roster_roles_changed" } });
      }
      status = googleStatusReply({
        ...connected,
        roster: {
          ...connected.roster,
          entries: [
            ...connected.roster.entries,
            {
              userId: newcomer,
              ...people[newcomer],
              state: "excluded",
              excludedRoles: { superAdmin: false, delegated: true, viaGroup: true },
              decidedAt: "2026-12-04T08:00:00Z",
              decidedBy: priya,
              reason: "Break-glass account kept offline",
              decisions: [
                {
                  decision: "excluded",
                  reason: "Break-glass account kept offline",
                  decidedBy: priya,
                  decidedAt: "2026-12-04T08:00:00Z",
                },
              ],
            },
          ],
        },
      });
      return route.fulfill({ json: status });
    });
    await openScreen(page, () => status, () => googleLatestReply(partialRun as never, "verified"));

    const rosterSection = page.getByRole("region", { name: "Administrator roster", exact: true });
    const differences = rosterSection.getByRole("table", { name: "Differences", exact: true });
    await expect(differences.getByText("New administrator, not yet in roster", { exact: true })).toBeVisible();
    await expect(differences.getByText("Delegated admin, through a group", { exact: true })).toBeVisible();
    await expect(fact(page, "Roster")).toHaveText("1 difference open");
    const run = page.getByRole("region", { name: "Tests", exact: true });
    await expect(run.getByText(/^Partly covered/)).toBeVisible();
    await expect(run.getByText("Insufficient evidence", { exact: true })).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    await differences.getByRole("button", { name: "Review", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Review administrator difference", exact: true });
    await drawer.getByRole("button", { name: "Save decision", exact: true }).click();
    expect(decisions).toEqual([]);
    await drawer.getByRole("radio", { name: /Exclude from the checked population/ }).check();
    await drawer.getByRole("button", { name: "Save decision", exact: true }).click();
    expect(decisions).toEqual([]);
    await drawer.getByRole("textbox", { name: "Reason" }).fill("Break-glass account kept offline");
    await drawer.getByRole("button", { name: "Save decision", exact: true }).click();
    // The roles changed since the drawer opened: it stays open with the current roles and asks again.
    await expect(drawer.getByRole("alert").first()).toBeVisible();
    await expect(drawer.getByText(/Super admin and Delegated admin, through a group/)).toBeVisible();
    await expect(drawer.getByRole("textbox", { name: "Reason" })).toHaveValue("Break-glass account kept offline");
    await drawer.getByRole("button", { name: "Save decision", exact: true }).click();
    await expect(drawer).toBeHidden();
    expect(decisions).toEqual([
      {
        decision: "exclude",
        reason: "Break-glass account kept offline",
        shownRoles: { superAdmin: false, delegated: true, viaGroup: true },
      },
      {
        decision: "exclude",
        reason: "Break-glass account kept offline",
        shownRoles: { superAdmin: true, delegated: true, viaGroup: true },
      },
    ]);
    await expect(differences).toHaveCount(0);
    const confirmed = rosterSection.getByRole("table", { name: "Confirmed roster", exact: true });
    await expect(confirmed.getByText("Break-glass account kept offline", { exact: true })).toBeVisible();
    await expect(notifications(page).getByText("Administrator excluded.", { exact: true })).toBeVisible();
  });

  test("shows enrollment and enforcement as separate parts of a scheduled run, with the check to open", async ({ page }) => {
    await openScreen(page, () => googleStatusReply(connected), () => googleLatestReply(wireRun(failedAdminRun) as never, "verified"));
    const header = pageHeader(page);
    await expect(header.getByText("Connected", { exact: true })).toBeVisible();
    await expect(header.getByRole("button", { name: "Run again", exact: true })).toBeVisible();
    await expect(fact(page, "Schedule")).toHaveText("Every 24 hours");
    await expect(fact(page, "Roster")).toHaveText("3 accounts");
    const run = page.getByRole("region", { name: "Tests", exact: true });
    const testsTable = run.getByRole("table", { name: "Google Workspace tests", exact: true });
    await expect(testsTable.getByRole("link", { name: "Super admin 2-Step Verification" }))
      .toHaveAttribute("href", /\/tests\?rule=google-workspace\.selected-super-admin-2sv/);
    await expect(run.getByText("Failed", { exact: true })).toBeVisible();
    await expect(run.getByText(/3 of 3 active roster accounts/)).toBeVisible();
    await expect(run.getByText(/2 of 3 active roster accounts/)).toBeVisible();
    await expect(run.getByRole("link", { name: "Open check", exact: true })).toHaveAttribute(
      "href",
      /google-admin-2sv-77/,
    );
    await expect(run.getByRole("button", { name: "Export collection", exact: true })).toHaveCount(0);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("disconnect asks once, then shows that no token is stored and the schedule stopped", async ({ page }) => {
    let status = googleStatusReply(connected);
    let disconnects = 0;
    await page.route("**/api/connectors/google-workspace/disconnect", (route) => {
      disconnects += 1;
      status = googleStatusReply({
        ...connected,
        grant: null,
        schedule: { enabled: false, intervalHours: 24, nextRunAt: null },
      });
      return route.fulfill({ json: { revokedAtGoogle: true, status } });
    });
    await openScreen(page, () => status);

    const header = pageHeader(page);
    const access = page.getByRole("region", { name: "Access", exact: true });
    await header.getByRole("button", { name: "More Google Workspace actions", exact: true }).click();
    await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();
    const confirm = page.getByRole("alertdialog", { name: "Disconnect Google Workspace?", exact: true });
    await expect(confirm).toContainText("revokes the stored token at Google");
    await expectZeroAxeViolations(page);
    await confirm.getByRole("button", { name: "Disconnect", exact: true }).click();
    await expect(confirm).toBeHidden();
    expect(disconnects).toBe(1);
    await expect(access.getByText("No token stored", { exact: true })).toBeVisible();
    await expect(fact(page, "Schedule")).toHaveText("Off");
    await expect(fact(page, "Next run")).toHaveText("Not scheduled");
    await expect(notifications(page).getByText("Google Workspace disconnected.", { exact: true })).toBeVisible();
  });

  test("a token Google refused keeps the schedule on, offers one way to reconnect and lets an operator turn it off", async ({ page }) => {
    let status = googleStatusReply({ ...connected, grant: null, health: "revoked" });
    const scheduleBodies: unknown[] = [];
    await page.route("**/api/connectors/google-workspace/schedule", (route) => {
      scheduleBodies.push(route.request().postDataJSON());
      status = googleStatusReply({
        ...connected,
        grant: null,
        health: "revoked",
        schedule: { enabled: false, intervalHours: 24, nextRunAt: null },
      });
      return route.fulfill({ json: status });
    });
    await openScreen(page, () => status);
    const header = pageHeader(page);
    const banner = page.getByRole("alert").filter({ hasText: "Google no longer accepts the stored access" });
    await expect(banner).toBeVisible();
    await expect(banner.getByRole("button")).toHaveCount(0);
    const access = page.getByRole("region", { name: "Access", exact: true });
    await expect(fact(page, "Schedule")).toHaveText("Every 24 hours");
    await expect(access.getByRole("button")).toHaveCount(0);
    await header.getByRole("button", { name: "Reconnect", exact: true }).click();
    const reconnect = page.getByRole("dialog", { name: "Reconnect Google Workspace", exact: true });
    await expect(reconnect).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
    await reconnect.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(reconnect).toBeHidden();

    // Turning the schedule on needs stored access; turning it off does not.
    await expect(header.getByRole("button", { name: /^(Edit|Enable) schedule$/ })).toHaveCount(0);
    await header.getByRole("button", { name: "More Google Workspace actions", exact: true }).click();
    await expect(page.getByRole("menuitem", { name: /^(Edit|Enable) schedule$/ })).toHaveCount(0);
    await page.getByRole("menuitem", { name: "Disable schedule", exact: true }).click();
    await expect(fact(page, "Schedule")).toHaveText("Off");
    expect(scheduleBodies).toEqual([{ enabled: false, intervalHours: 24 }]);
    await header.getByRole("button", { name: "More Google Workspace actions", exact: true }).click();
    await expect(page.getByRole("menuitem", { name: "Disable schedule", exact: true })).toHaveCount(0);
    await page.keyboard.press("Escape");
  });

  test("starts consent only from the header while access is stored or was never given", async ({ page }) => {
    let status = googleStatusReply();
    await openScreen(page, () => status);
    const header = pageHeader(page);
    const access = page.getByRole("region", { name: "Access", exact: true });
    await expect(header.getByRole("button", { name: "Connect Google Workspace", exact: true })).toBeVisible();
    await expect(access.getByRole("button")).toHaveCount(0);
    status = googleStatusReply(connected);
    await page.reload();
    await expect(header.getByRole("button", { name: "Run now", exact: true })).toBeVisible();
    await expect(access.getByText("Priya Shah", { exact: true })).toBeVisible();
    await expect(access.getByRole("button")).toHaveCount(0);
    // Each granted scope by what it reads, with the scope itself as secondary text.
    await expect(access.getByText("Read administrator roles", { exact: true })).toBeVisible();
    for (const scope of GOOGLE_SCOPES) {
      await expect(access.getByText(scope, { exact: true })).toBeVisible();
    }
    await expectNoHorizontalOverflow(page);
  });

  test("reopens an excluded administrator who gained a role and returns an excluded one to the roster with a reason", { tag: "@narrow" }, async ({
    page,
  }) => {
    const escalated = "114509812345678904001";
    const excluded = {
      userId: escalated,
      ...people[escalated],
      state: "excluded",
      excludedRoles: { superAdmin: false, delegated: true, viaGroup: false },
      decidedAt: "2026-12-02T10:00:00Z",
      decidedBy: priya,
      reason: "Help desk, no admin console",
      decisions: [
        { decision: "excluded", reason: "Help desk, no admin console", decidedBy: priya, decidedAt: "2026-12-02T10:00:00Z" },
        { decision: "added", reason: "Help desk lead", decidedBy: priya, decidedAt: "2026-11-20T09:00:00Z" },
      ],
    };
    let status = googleStatusReply({
      ...connected,
      roster: {
        ...connected.roster,
        entries: [...connected.roster.entries, excluded],
        differences: [
          {
            userId: escalated,
            ...people[escalated],
            kind: "new",
            administrator: { userId: escalated, superAdmin: true, delegated: true, viaGroup: false },
            exclusion: excluded,
            cause: "roles_changed",
            decisions: excluded.decisions,
          },
        ],
      },
    });
    const decisions: unknown[] = [];
    await page.route(`**/api/connectors/google-workspace/roster/${escalated}`, (route) => {
      decisions.push(route.request().postDataJSON());
      return route.fulfill({ json: status });
    });
    await openScreen(page, () => status);
    const rosterSection = page.getByRole("region", { name: "Administrator roster", exact: true });
    const differences = rosterSection.getByRole("table", { name: "Differences", exact: true });
    await expect(differences.getByText("Jordan Alvarez", { exact: true })).toBeVisible();
    await expect(differences.getByText(/it-helpdesk@northwind\.example/)).toBeVisible();
    await expect(differences.getByText("Role changed since it was excluded", { exact: true })).toBeVisible();
    await expect(differences.getByText(/Help desk, no admin console/)).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // The review drawer lists every earlier decision with its reason, who decided and when.
    await differences.getByRole("button", { name: "Review", exact: true }).click();
    const review = page.getByRole("dialog", { name: "Review administrator difference", exact: true });
    const earlier = review.getByRole("list", { name: "Earlier decisions", exact: true }).getByRole("listitem");
    await expect(earlier).toHaveCount(2);
    await expect(earlier.nth(0)).toContainText("Help desk, no admin console");
    await expect(earlier.nth(0)).toContainText("Priya Shah");
    await expect(earlier.nth(1)).toContainText("Help desk lead");
    await expectZeroAxeViolations(page);
    await review.getByRole("button", { name: "Cancel", exact: true }).click();

    // The difference settled, the excluded account goes back to the roster by a decision.
    status = googleStatusReply({
      ...connected,
      roster: { ...connected.roster, entries: [...connected.roster.entries, excluded] },
    });
    await page.reload();
    const confirmed = rosterSection.getByRole("table", { name: "Confirmed roster", exact: true });
    if ((page.viewportSize()?.width ?? 1440) < 640) {
      await confirmed.getByRole("button", { name: "Return to roster: Jordan Alvarez", exact: true }).click();
    } else {
      await confirmed.getByRole("button", { name: "Actions for Jordan Alvarez", exact: true }).click();
      await page.getByRole("menuitem", { name: "Return to roster", exact: true }).click();
    }
    const drawer = page.getByRole("dialog", { name: "Return to roster", exact: true });
    await expect(drawer.getByRole("radio")).toHaveCount(0);
    await drawer.getByRole("button", { name: "Return to roster", exact: true }).click();
    expect(decisions).toEqual([]);
    await drawer.getByRole("textbox", { name: "Reason" }).fill("Now runs the admin console");
    await drawer.getByRole("button", { name: "Return to roster", exact: true }).click();
    await expect(drawer).toBeHidden();
    expect(decisions).toEqual([{ decision: "accept", reason: "Now runs the admin console", shownRoles: null }]);
  });

  test("at 360 px each administrator reads as one stacked row with its action inside it", { tag: "@webkit" }, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 800 });
    const helpdesk = "114509812345678904001";
    const excluded = {
      userId: roster[1],
      ...people[roster[1]],
      state: "excluded",
      excludedRoles: { superAdmin: true, delegated: false, viaGroup: false },
      decidedAt: "2026-12-02T10:00:00Z",
      decidedBy: priya,
      reason: "Contractor, no console use",
      decisions: [
        { decision: "excluded", reason: "Contractor, no console use", decidedBy: priya, decidedAt: "2026-12-02T10:00:00Z" },
      ],
    };
    await openScreen(page, () => googleStatusReply({
      ...connected,
      roster: {
        ...connected.roster,
        entries: [connected.roster.entries[0], excluded],
        differences: [{
          userId: helpdesk,
          ...people[helpdesk],
          kind: "new",
          administrator: { userId: helpdesk, superAdmin: false, delegated: true, viaGroup: false },
          exclusion: null,
          cause: "became_administrator",
          decisions: [],
        }],
      },
    }));
    const rosterSection = page.getByRole("region", { name: "Administrator roster", exact: true });
    const confirmed = rosterSection.getByRole("table", { name: "Confirmed roster", exact: true });
    const returnButton = confirmed.getByRole("button", { name: "Return to roster: Marcus Chen", exact: true });
    await expect(returnButton).toBeVisible();
    await expect(confirmed.getByRole("columnheader")).toHaveCount(1);
    const differences = rosterSection.getByRole("table", { name: "Differences", exact: true });
    await expect(differences.getByRole("columnheader")).toHaveCount(1);
    for (const button of [returnButton, differences.getByRole("button", { name: "Review", exact: true })]) {
      const box = await button.boundingBox();
      expect(box).not.toBeNull();
      expect(box!.x + box!.width).toBeLessThanOrEqual(360);
    }
    // An email wraps only between its parts.
    const email = confirmed.getByText(/marcus\.chen@/);
    expect(await email.locator("wbr").count()).toBeGreaterThan(0);
    await expectNoHorizontalOverflow(page);
    await expectZeroAxeViolations(page);
    await returnButton.click();
    await expect(page.getByRole("dialog", { name: "Return to roster", exact: true })).toBeVisible();
  });

  test("a run that read no account shows the parts as not read", async ({ page }) => {
    const unreadRun = {
      ...wireRun(failedAdminRun),
      receipt: {
        ...wireRun(failedAdminRun).receipt,
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        sourceErrors: { discovery: "authentication", accounts: "authentication" },
        check: { ruleVersion: GOOGLE_ADMIN_RULE_VERSION, outcome: "insufficient_evidence" },
        enrollment: { satisfied: 0, total: 0 },
        enforcement: { satisfied: 0, total: 0 },
        administrators: [],
        observations: [],
      },
    };
    await openScreen(page, () => googleStatusReply({ ...connected, grant: null, health: "revoked" }),
      () => googleLatestReply(unreadRun as never, "revoked"));
    const run = page.getByRole("region", { name: "Tests", exact: true });
    await expect(run.getByText("Not read", { exact: true })).toHaveCount(2);
    await expect(run.getByText(/0 of 0/)).toHaveCount(0);
  });

  test("shows NotSetUp with no server variable name when scheduled collection is not set up, and on-demand consent keeps no token", async ({ page }) => {
    await openScreen(page, () => googleStatusReply({ unattended: "not_set_up" }));
    const access = page.getByRole("region", { name: "Access", exact: true });
    await expectNotSetUp(access.getByRole("group", { name: "Scheduled collection", exact: true }), { isOperator: true, inSetupCheck: false });
    await expect(page.getByRole("region", { name: "Scheduled collection" })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: /Schedule/i })).toHaveCount(0);
    await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
    await expect(page.getByRole("region", { name: "Self-hosted setup" })).toHaveCount(0);
    expect(await page.locator("body").innerText()).not.toMatch(/OPEN_COMPLIANCE_/);
    await expect(fact(page, "Schedule")).toHaveText("Not set up");
    await pageHeader(page).getByRole("button", { name: "Connect Google Workspace", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Connect Google Workspace", exact: true });
    await expect(drawer.getByText(/Open Compliance keeps no token/)).toBeVisible();
    expect(await drawer.innerText()).not.toMatch(/OPEN_COMPLIANCE_/);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("a roster seeded at upgrade notes the upgrade date without naming server environment variables", async ({ page }) => {
    await openScreen(page, () => googleStatusReply({
      ...connected,
      roster: {
        ...connected.roster,
        seededAt: "2026-12-01T09:00:00Z",
      },
    }));
    const confirmed = page.getByRole("region", { name: "Confirmed roster", exact: true });
    await expect(confirmed.locator('time[datetime="2026-12-01T09:00:00Z"]')).toHaveCount(1);
    expect(await page.locator("body").innerText()).not.toMatch(/OPEN_COMPLIANCE_/);
  });
});
