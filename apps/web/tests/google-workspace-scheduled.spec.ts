import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  decodeGoogleAdminReceipt,
  decodeGoogleWorkspaceStatus,
  GOOGLE_ADMIN_RULE_VERSION,
  GOOGLE_SCOPES,
} from "../src/google-workspace/transport";
import type { NarrowedGoogleAdminRun } from "../src/google-workspace/types";
import { contractProperties, googleLatestReply, googleStatusReply } from "./support/google-contract";
import { notifications } from "./support/toast";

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
});
