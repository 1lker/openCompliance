import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type InstallationIdentity = components["schemas"]["InstallationIdentity"];
type RestoreDrill = components["schemas"]["RestoreDrill"];

const BACKUP_TAKEN_AT = "2026-12-08T02:15:00Z";
const BACKUP_DIGEST = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const admin: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
    { capability: "legal_hold", reach: "workspace" },
  ],
};

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "devon-brooks",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marcus-lee",
  role: "reviewer",
};

const emptyGroup = { total: 0, items: [], nextCursor: null };

const sampleDrill: RestoreDrill = {
  id: "41",
  performedAt: "2026-12-09T10:30:00Z",
  performedByMemberId: admin.memberId,
  performedBy: { id: admin.memberId, displayName: "Priya Shah", active: true },
  sourceBackupDigest: BACKUP_DIGEST,
  verifyRecoveryPassed: true,
  verifyRecoveryReport: {
    database: "current",
    transientSignIn: "absent",
    privateEvidence: "verified",
  },
  durationSeconds: 252,
  notes: "Restored into an isolated test host and checked database and evidence files.",
  recordedAt: "2026-12-09T10:35:00Z",
};

const sampleControl = {
  id: "7",
  title: "Backup and recovery verification",
  objective: "Verify backups restore cleanly on a regular cadence.",
  scope: "Production database and evidence store",
  ownerMemberId: admin.memberId,
  owner: { id: admin.memberId, displayName: "Priya Shah", active: true },
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-01-15",
  createdByMemberId: admin.memberId,
  createdAt: "2026-10-01T09:00:00Z",
  revision: 1,
  revisedAt: "2026-10-01T09:00:00Z",
  revisedByMemberId: admin.memberId,
  revisedBy: { id: admin.memberId, displayName: "Priya Shah", active: true },
};

async function routeBaseWorkspace(
  page: Page,
  access: WorkspaceAccess,
  collectionPause: () => { mode: InstallationIdentity["mode"]; restoredFromBackupAt?: string } | undefined,
) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => {
    const pause = collectionPause();
    return route.fulfill({
      json: {
        access,
        total: 0,
        passed: 0,
        failed: 0,
        insufficientEvidence: 0,
        repositoryCount: 0,
        tenantCount: 0,
        latestCheckedAt: null,
        recentChecks: [],
        ...(pause ? { collectionPause: pause } : {}),
      },
    });
  });
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access,
      asOf: "2026-12-09T12:00:00Z",
      total: 0,
      groups: { overdue: emptyGroup, dueSoon: emptyGroup, waiting: emptyGroup, later: emptyGroup, noDate: emptyGroup },
    },
  }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [] } }));
  await page.route("**/api/workspace/setup-checklist", (route) => route.fulfill({
    json: { access, asOf: "2026-12-09T12:00:00Z", complete: true, stages: [] },
  }));
  await page.route(/\/api\/workspace\/activity(?:\?|$)/, (route) => route.fulfill({
    json: { access, events: [], nextBefore: null },
  }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access, scope: "mine", asOf: "2026-12-09", totalOverdue: 0, requests: [], nextAfter: null },
  }));
  await page.route("**/api/workspace/readiness/needs-attention*", (route) => route.fulfill({
    json: {
      access,
      asOf: "2026-12-09T12:00:00Z",
      limitPerGroup: 10,
      groups: {
        overduePolicyAcknowledgements: { total: 0, partial: false, rows: [] },
        policyAcknowledgementRenewalsDue: { total: 0, partial: false, rows: [] },
      },
    },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({
    json: { access, entries: [], nextBefore: null },
  }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      configured: false,
      repository: null,
      scopeStatus: "not_configured",
      lastVerifiedAt: null,
      asOf: "2026-12-09T12:00:00Z",
      coverage: null,
      cadence: null,
      freshness: "unknown",
    },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      configured: false,
      requiresScopeRefresh: false,
      schedule: null,
      runs: [],
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({
    json: { workspaceId: access.workspaceId, memberId: access.memberId, tasks: [], nextBefore: null },
  }));
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) => route.fulfill({
    json: {
      access,
      checkedAt: "2026-12-09T12:00:00Z",
      ready: true,
      probes: [{ id: "active_operator", status: "ok", code: "operator_present" }],
      nextStep: "open_evidence",
    },
  }));
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => route.fulfill({
    json: { access, configured: true, keys: [], nextAfter: null },
  }));
}

test("administrator confirms a restored database as a drill, collection stays paused, and drills attach as evidence", async ({ page }) => {
  let identity: InstallationIdentity = {
    mode: "unconfirmed",
    collectionPaused: true,
    restoredFromBackupAt: BACKUP_TAKEN_AT,
    sourceBackupDigest: BACKUP_DIGEST,
  };
  const confirmBodies: unknown[] = [];
  const attachBodies: Array<{ controlId: string; body: unknown }> = [];

  await routeBaseWorkspace(page, admin, () =>
    identity.collectionPaused
      ? { mode: identity.mode, restoredFromBackupAt: identity.restoredFromBackupAt ?? undefined }
      : undefined,
  );
  await page.route("**/api/installation/identity", async (route) => {
    if (route.request().method() === "POST") {
      const payload = route.request().postDataJSON() as { workspaceId: string; memberId: string; mode: "production" | "drill" };
      confirmBodies.push(payload);
      if (identity.mode === "drill" && payload.mode === "production") {
        return route.fulfill({
          status: 409,
          json: {
            error: "drill_mode_permanent",
            message: "This database was confirmed as a drill copy and cannot be switched to production.",
          },
        });
      }
      identity = {
        ...identity,
        mode: payload.mode,
        collectionPaused: payload.mode !== "production",
        confirmedAt: "2026-12-09T12:05:00Z",
        confirmedBy: payload.memberId,
      };
      return route.fulfill({ json: { access: admin, identity } });
    }
    return route.fulfill({ json: { access: admin, identity } });
  });
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access: admin, drills: [sampleDrill], nextBefore: null },
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: admin, controls: [sampleControl], nextBefore: null, hasMore: false, owners: [sampleControl.owner] },
  }));
  await page.route(/\/api\/controls\/([^/]+)\/restore-drills$/, (route) => {
    const match = /\/api\/controls\/([^/]+)\/restore-drills$/.exec(new URL(route.request().url()).pathname);
    attachBodies.push({ controlId: match?.[1] ?? "", body: route.request().postDataJSON() });
    return route.fulfill({
      status: 201,
      json: {
        access: admin,
        link: {
          id: "901",
          restoreDrillId: sampleDrill.id,
          controlRevision: 1,
          attachedAt: "2026-12-09T12:10:00Z",
          attachedByMemberId: admin.memberId,
          attachedBy: sampleDrill.performedBy,
          performedAt: sampleDrill.performedAt,
          performedByMemberId: sampleDrill.performedByMemberId,
          performedBy: sampleDrill.performedBy,
          sourceBackupDigest: sampleDrill.sourceBackupDigest,
          verifyRecoveryPassed: sampleDrill.verifyRecoveryPassed,
          verifyRecoveryReport: sampleDrill.verifyRecoveryReport,
          durationSeconds: sampleDrill.durationSeconds,
          notes: sampleDrill.notes,
          recordedAt: sampleDrill.recordedAt,
        },
      },
    });
  });

  await page.goto("/");

  const main = page.getByRole("main");
  const alert = main.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(alert.locator(`time[datetime="${BACKUP_TAKEN_AT}"]`)).toBeVisible();
  await expect(main.getByRole("button", { name: "Confirm production" })).toBeVisible();
  await main.getByRole("button", { name: "Confirm drill" }).click();

  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Confirm drill" }).click();

  await expect(dialog).toBeHidden();
  expect(confirmBodies).toEqual([
    { workspaceId: admin.workspaceId, memberId: admin.memberId, mode: "drill" },
  ]);

  // Collection stays permanently paused with no button to switch to production.
  await expect(alert).toBeVisible();
  await expect(alert.locator(`time[datetime="${BACKUP_TAKEN_AT}"]`)).toBeVisible();
  await expect(main.getByRole("button", { name: "Confirm production" })).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Confirm drill" })).toHaveCount(0);

  // Settings › Workspace also shows the paused banner and lists restore drills that open and attach.
  await page.goto("/settings/workspace");
  await expect(page.getByRole("main").getByRole("alert").locator(`time[datetime="${BACKUP_TAKEN_AT}"]`)).toBeVisible();

  const drillsRegion = page.getByRole("region", { name: "Restore drills" });
  await expect(drillsRegion).toBeVisible();
  await drillsRegion.getByRole("link").first().click();

  const peek = page.getByRole("dialog", { name: "Restore drill" });
  await expect(peek).toBeVisible();
  await expect(peek.locator(`time[datetime="${sampleDrill.performedAt}"]`).first()).toBeVisible();
  await peek.getByRole("button", { name: "Attach as evidence" }).click();

  const drawer = page.getByRole("dialog", { name: "Attach as evidence" });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("checkbox", { name: new RegExp(sampleControl.title) }).click();
  await drawer.getByRole("button", { name: "Attach as evidence" }).click();

  await expect(drawer).toBeHidden();
  expect(attachBodies).toEqual([
    {
      controlId: sampleControl.id,
      body: {
        workspaceId: admin.workspaceId,
        memberId: admin.memberId,
        restoreDrillId: sampleDrill.id,
      },
    },
  ]);
});

test("non-administrator sees paused state with no action and reviewers cannot read restore drills", async ({ page }) => {
  let identityRequests = 0;
  let drillRequests = 0;

  await routeBaseWorkspace(page, controlOwner, () => ({
    mode: "unconfirmed",
    restoredFromBackupAt: BACKUP_TAKEN_AT,
  }));
  await page.route("**/api/installation/identity", (route) => {
    identityRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => {
    drillRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/");

  const main = page.getByRole("main");
  await expect(main.locator(`time[datetime="${BACKUP_TAKEN_AT}"]`)).toBeVisible();
  await expect(main.getByRole("alert")).toHaveCount(0);
  await expect(main.getByRole("button", { name: /Confirm/i })).toHaveCount(0);
  expect(identityRequests).toBe(0);

  // Reviewer attempting to open Settings › Workspace is refused without ever calling recovery routes.
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.goto("/settings/workspace");
  await expect(page.getByRole("region", { name: "Restore drills" })).toHaveCount(0);
  expect(identityRequests).toBe(0);
  expect(drillRequests).toBe(0);
});
