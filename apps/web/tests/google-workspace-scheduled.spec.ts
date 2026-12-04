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
      excluded: false,
      decidedAt: "2026-12-03T09:05:00Z",
      decidedBy: priya,
      reason: "Confirmed super admin",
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
  test("connects through a consent form that names the encrypted refresh token and the exact scopes, then schedules", async ({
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

    const access = page.getByRole("region", { name: "Google access", exact: true });
    await expect(access.getByText("No token stored", { exact: true })).toBeVisible();
    await expect(access.getByText(/keeps an encrypted refresh token/)).toBeVisible();
    await expect(page.getByText(/keeps no Google access token/)).toHaveCount(0);

    await page.getByRole("button", { name: "Start collection", exact: true }).click();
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

    // A stored grant: the schedule can be enabled.
    status = googleStatusReply({ grant: connected.grant, roster: connected.roster });
    await page.reload();
    await expect(access.getByText("Priya Shah", { exact: true })).toBeVisible();
    await access.getByRole("button", { name: "Enable schedule", exact: true }).click();
    const scheduleDrawer = page.getByRole("dialog", { name: "Enable schedule", exact: true });
    await scheduleDrawer.getByRole("button", { name: "Enable schedule", exact: true }).click();
    await expect(scheduleDrawer).toBeHidden();
    expect(scheduleBodies).toEqual([{ enabled: true, intervalHours: 24 }]);
    await expect(access.getByText("Every 24 hours", { exact: true })).toBeVisible();
    await expect(notifications(page).getByText("Schedule saved.", { exact: true })).toBeVisible();
    await dismissToasts(page);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("lists roster differences, keeps coverage partial and records an accept or exclude decision with a reason", async ({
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
            kind: "new",
            administrator: { userId: newcomer, superAdmin: false, delegated: true, viaGroup: true },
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
      status = googleStatusReply({
        ...connected,
        roster: {
          ...connected.roster,
          entries: [
            ...connected.roster.entries,
            {
              userId: newcomer,
              excluded: true,
              decidedAt: "2026-12-04T08:00:00Z",
              decidedBy: priya,
              reason: "Break-glass account kept offline",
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
    const run = page.getByRole("region", { name: "Latest collection", exact: true });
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
    await expect(drawer).toBeHidden();
    expect(decisions).toEqual([{ decision: "exclude", reason: "Break-glass account kept offline" }]);
    await expect(differences).toHaveCount(0);
    const confirmed = rosterSection.getByRole("table", { name: "Confirmed roster", exact: true });
    await expect(confirmed.getByText("Break-glass account kept offline", { exact: true })).toBeVisible();
    await expect(notifications(page).getByText("Administrator excluded.", { exact: true })).toBeVisible();
  });

  test("shows enrollment and enforcement as separate parts of a scheduled run, with the check to open", async ({ page }) => {
    await openScreen(page, () => googleStatusReply(connected), () => googleLatestReply(wireRun(failedAdminRun) as never, "verified"));
    const run = page.getByRole("region", { name: "Latest collection", exact: true });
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

    const access = page.getByRole("region", { name: "Google access", exact: true });
    await access.getByRole("button", { name: "Disconnect", exact: true }).click();
    const confirm = page.getByRole("alertdialog", { name: "Disconnect Google Workspace?", exact: true });
    await expect(confirm).toContainText("revokes the stored token at Google");
    await expectZeroAxeViolations(page);
    await confirm.getByRole("button", { name: "Disconnect", exact: true }).click();
    await expect(confirm).toBeHidden();
    expect(disconnects).toBe(1);
    await expect(access.getByText("No token stored", { exact: true })).toBeVisible();
    await expect(access.getByText("Disabled", { exact: true })).toBeVisible();
    await expect(notifications(page).getByText("Google Workspace disconnected.", { exact: true })).toBeVisible();
  });

  test("a token Google refused shows the revoked state and who can reconnect", async ({ page }) => {
    await openScreen(page, () =>
      googleStatusReply({ ...connected, grant: null, health: "revoked", schedule: { enabled: false, intervalHours: 24, nextRunAt: null } }),
    );
    const banner = page.getByRole("alert").filter({ hasText: "Google no longer accepts the stored access" });
    await expect(banner).toContainText("Any operator in this workspace can reconnect");
    await page.getByRole("button", { name: "Reconnect", exact: true }).click();
    await expect(page.getByRole("dialog", { name: "Reconnect Google Workspace", exact: true })).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("says up front that scheduled collection is not set up, and on-demand consent keeps no token", async ({ page }) => {
    await openScreen(page, () => googleStatusReply({ unattended: "not_set_up" }));
    await expect(page.getByText("Scheduled collection is not set up on this server", { exact: true })).toBeVisible();
    await expect(page.getByText(/A server administrator sets OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE/)).toBeVisible();
    await expect(page.getByRole("heading", { name: "Schedule", exact: true })).toHaveCount(0);
    await page.getByRole("button", { name: "Start collection", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Connect Google Workspace", exact: true });
    await expect(drawer.getByText(/Open Compliance keeps no token/)).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });
});
