import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { refusedSave } from "./support/refusedSave";
import { notifications } from "./support/toast";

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

const pureAdmin: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "samira-patel",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "legal_hold", reach: "workspace" },
  ],
};

const adminControlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "devon-brooks",
  role: "operator",
  presets: ["administrator", "control_owner"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "contribution", reach: "own_controls" },
    { capability: "test_settings", reach: "workspace" },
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
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({
    json: {
      access,
      asOf: "2026-12-09T12:00:00Z",
      dueSoonDays: 7,
      asked: ["connector_attention"],
      groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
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
  await expect(alert).toHaveCount(1);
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
  await expect(alert).toHaveCount(1);
  await expect(alert.locator(`time[datetime="${BACKUP_TAKEN_AT}"]`)).toBeVisible();
  await expect(main.getByRole("button", { name: "Confirm production" })).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Confirm drill" })).toHaveCount(0);

  // Settings › Server health shows the single shell paused banner and lists restore drills that open and attach.
  await page.goto("/settings/workspace?section=server-health");
  const settingsAlerts = page.getByRole("main").getByRole("alert");
  await expect(settingsAlerts).toHaveCount(1);
  await expect(settingsAlerts.locator(`time[datetime="${BACKUP_TAKEN_AT}"]`)).toBeVisible();

  const drillsRegion = page.getByRole("region", { name: "Restore drills" });
  await expect(drillsRegion).toBeVisible();
  await drillsRegion.getByRole("link").first().click();

  const peek = page.getByRole("dialog", { name: "Restore drill" });
  await expect(peek).toBeVisible();
  await expect(peek.locator(`time[datetime="${sampleDrill.performedAt}"]`)).toHaveCount(1);
  await peek.getByRole("button", { name: "Attach as evidence" }).click();

  // Only one drawer is open at a time: opening Attach hides the peek, cancelling brings it back.
  const drawer = page.getByRole("dialog", { name: "Attach as evidence" });
  await expect(drawer).toBeVisible();
  await expect(peek).toBeHidden();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toBeHidden();
  await expect(peek).toBeVisible();

  await peek.getByRole("button", { name: "Attach as evidence" }).click();
  await expect(drawer).toBeVisible();
  await expect(peek).toBeHidden();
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

  // Success toast View link targets the canonical control record Evidence tab.
  const viewLink = notifications(page).getByRole("link", { name: "View" });
  await expect(viewLink).toBeVisible();
  await expect(viewLink).toHaveAttribute("href", `/controls/${sampleControl.id}?tab=evidence`);
});

test("pure administrator sees restored-install banner on My work, keeps banner on non-auth confirm errors, and confirms production", async ({ page }) => {
  let identity: InstallationIdentity = {
    mode: "unconfirmed",
    collectionPaused: true,
    restoredFromBackupAt: BACKUP_TAKEN_AT,
    sourceBackupDigest: BACKUP_DIGEST,
  };
  let confirmAttempts = 0;
  const confirmBodies: unknown[] = [];
  const conflictMessage = "This database was confirmed as a drill copy and cannot be switched to production.";

  await routeBaseWorkspace(page, pureAdmin, () => undefined);
  await page.route("**/api/installation/identity", async (route) => {
    if (route.request().method() === "POST") {
      const payload = route.request().postDataJSON() as { workspaceId: string; memberId: string; mode: "production" | "drill" };
      confirmBodies.push(payload);
      confirmAttempts += 1;
      if (confirmAttempts === 1) {
        return route.fulfill({ status: 404, json: { error: "not_found" } });
      }
      if (confirmAttempts === 2) {
        return route.fulfill({
          status: 409,
          json: {
            error: "drill_mode_permanent",
            message: conflictMessage,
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
      return route.fulfill({ json: { access: pureAdmin, identity } });
    }
    return route.fulfill({ json: { access: pureAdmin, identity } });
  });
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access: pureAdmin, drills: [sampleDrill], nextBefore: null },
  }));

  // Pure Administrator lands on My work and immediately sees the shell banner and confirm actions.
  await page.goto("/");
  await expect(page).toHaveURL(/\/my-work$/);

  const main = page.getByRole("main");
  const alert = main.getByRole("alert");
  await expect(alert).toHaveCount(1);
  await expect(alert.locator(`time[datetime="${BACKUP_TAKEN_AT}"]`)).toBeVisible();

  await main.getByRole("button", { name: "Confirm production" }).click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toBeVisible();

  // A 404 confirm failure stays inline in the dialog without closing it or erasing the pause banner.
  await dialog.getByRole("button", { name: "Confirm production" }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(alert).toHaveCount(1);

  // A 409 drill_mode_permanent conflict also surfaces inline without erasing the pause banner.
  await dialog.getByRole("button", { name: "Confirm production" }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("alert")).toContainText(conflictMessage);
  await expect(alert).toHaveCount(1);

  // Confirming production succeeds, closes the dialog, and clears the pause banner.
  await dialog.getByRole("button", { name: "Confirm production" }).click();
  await expect(dialog).toBeHidden();
  await expect(alert).toHaveCount(0);
  expect(confirmBodies).toEqual([
    { workspaceId: pureAdmin.workspaceId, memberId: pureAdmin.memberId, mode: "production" },
    { workspaceId: pureAdmin.workspaceId, memberId: pureAdmin.memberId, mode: "production" },
    { workspaceId: pureAdmin.workspaceId, memberId: pureAdmin.memberId, mode: "production" },
  ]);

  // Pure Administrator can inspect restore drills on Settings › Server health, without an Attach action.
  await page.goto("/settings/workspace?section=server-health");
  const drillsRegion = page.getByRole("region", { name: "Restore drills" });
  await expect(drillsRegion).toBeVisible();
  await drillsRegion.getByRole("link").first().click();
  const peek = page.getByRole("dialog", { name: "Restore drill" });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("button", { name: "Attach as evidence" })).toHaveCount(0);
});

test("identity read retries transient failures and surfaces a retryable failure preserving Home pause context", async ({ page }) => {
  let identityReads = 0;
  let failIdentity = true;

  await routeBaseWorkspace(page, admin, () => ({
    mode: "unconfirmed",
    restoredFromBackupAt: BACKUP_TAKEN_AT,
  }));
  await page.route("**/api/installation/identity", (route) => {
    identityReads += 1;
    if (failIdentity) {
      return route.fulfill({ status: 502, json: { error: "bad_gateway" } });
    }
    return route.fulfill({
      json: {
        access: admin,
        identity: {
          mode: "unconfirmed",
          collectionPaused: true,
          restoredFromBackupAt: BACKUP_TAKEN_AT,
          sourceBackupDigest: BACKUP_DIGEST,
        },
      },
    });
  });

  await page.goto("/");

  const main = page.getByRole("main");
  const failureAlert = main.getByRole("alert");
  await expect(failureAlert).toBeVisible();
  await expect(failureAlert.locator(`time[datetime="${BACKUP_TAKEN_AT}"]`)).toBeVisible();
  const retryButton = main.getByRole("button", { name: "Retry" });
  await expect(retryButton).toBeVisible();
  expect(identityReads).toBeGreaterThanOrEqual(2);

  const readsBeforeRetry = identityReads;
  failIdentity = false;
  await retryButton.click();
  await expect(main.getByRole("button", { name: "Confirm production" })).toBeVisible();
  expect(identityReads).toBeGreaterThan(readsBeforeRetry);
});

test("non-administrator sees paused state with no action and non-administrators and reviewers cannot read restore drills", async ({ page }) => {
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

  // ControlOwner without workspace administration is refused Settings › Server health with zero recovery calls.
  await page.goto("/settings/workspace?section=server-health");
  await expect(page.getByRole("region", { name: "Restore drills" })).toHaveCount(0);
  expect(identityRequests).toBe(0);
  expect(drillRequests).toBe(0);

  // Reviewer attempting to open Settings › Server health is also refused without calling recovery routes.
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.goto("/settings/workspace?section=server-health");
  await expect(page.getByRole("region", { name: "Restore drills" })).toHaveCount(0);
  expect(identityRequests).toBe(0);
  expect(drillRequests).toBe(0);
});

test("attach picker limits controls to those the administrator can change and stale-ownership 403 stays inline without refusing Settings › Server health", async ({ page }) => {
  let currentSession: WorkspaceAccess = adminControlOwner;
  let nextAttachSession: WorkspaceAccess | undefined;
  let sessionReads = 0;

  const demotedPureAdmin: WorkspaceAccess = {
    ...pureAdmin,
    memberId: adminControlOwner.memberId,
  };
  const ownedControl = {
    ...sampleControl,
    id: "7",
    title: "Backup and recovery verification",
    ownerMemberId: adminControlOwner.memberId,
    owner: { id: adminControlOwner.memberId, displayName: "Devon Brooks", active: true },
  };
  const otherOwnerControl = {
    ...sampleControl,
    id: "8",
    title: "Production access review",
    ownerMemberId: admin.memberId,
    owner: { id: admin.memberId, displayName: "Priya Shah", active: true },
  };

  await routeBaseWorkspace(page, adminControlOwner, () => undefined);
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: currentSession });
  });
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) => {
    const canAdmin = currentSession.capabilities?.some((grant) => grant.capability === "workspace_administration");
    if (!canAdmin) {
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    return route.fulfill({
      json: {
        access: currentSession,
        checkedAt: "2026-12-09T12:00:00Z",
        ready: true,
        probes: [{ id: "active_operator", status: "ok", code: "operator_present" }],
        nextStep: "open_evidence",
      },
    });
  });
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => route.fulfill({
    json: { access: currentSession, configured: true, keys: [], nextAfter: null },
  }));
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: {
      access: currentSession,
      identity: { mode: "production", collectionPaused: false },
    },
  }));
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access: currentSession, drills: [sampleDrill], nextBefore: null },
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: currentSession,
      controls: [ownedControl, otherOwnerControl],
      nextBefore: null,
      hasMore: false,
      owners: [ownedControl.owner, otherOwnerControl.owner],
    },
  }));
  await page.route(/\/api\/controls\/([^/]+)\/restore-drills$/, (route) => {
    if (nextAttachSession) {
      currentSession = nextAttachSession;
      nextAttachSession = undefined;
    }
    return route.fulfill({
      status: 403,
      json: { error: "role_not_allowed" },
    });
  });

  await page.goto("/settings/workspace?section=server-health");
  const drillsRegion = page.getByRole("region", { name: "Restore drills" });
  await expect(drillsRegion).toBeVisible();
  await drillsRegion.getByRole("link").first().click();

  const peek = page.getByRole("dialog", { name: "Restore drill" });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "Attach as evidence" }).click();

  const drawer = page.getByRole("dialog", { name: "Attach as evidence" });
  await expect(drawer).toBeVisible();
  // Picker only offers controls the administrator owns (matches server route guard + require_own_control).
  await expect(drawer.getByRole("checkbox", { name: new RegExp(ownedControl.title) })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: new RegExp(otherOwnerControl.title) })).toHaveCount(0);

  // Race: control ownership was reassigned while the drawer was open, so POST returns 403 role_not_allowed
  // while the session still holds attachRestoreDrill capability.
  const readsBeforeSubmit = sessionReads;
  await drawer.getByRole("checkbox", { name: new RegExp(ownedControl.title) }).click();
  await drawer.getByRole("button", { name: "Attach as evidence" }).click();

  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("alert")).toBeVisible();
  expect(sessionReads).toBeGreaterThan(readsBeforeSubmit);

  // Dismissing the drawer leaves Settings › Server health open and restores the peek (never kicked to ViewUnavailable).
  await drawer.getByRole("button", { name: "Cancel" }).click();
  const discardDialog = page.getByRole("alertdialog");
  await expect(discardDialog).toBeVisible();
  await discardDialog.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();
  await expect(drillsRegion).toBeVisible();
  await expect(peek).toBeVisible();

  // If the administrator loses contribution:own_controls (demoted to pure Administrator), 403 role_not_allowed
  // closes the drawer and refreshes session access while keeping Settings › Server health accessible without Attach.
  await peek.getByRole("button", { name: "Attach as evidence" }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("checkbox", { name: new RegExp(ownedControl.title) }).click();
  nextAttachSession = demotedPureAdmin;
  await drawer.getByRole("button", { name: "Attach as evidence" }).click();

  await expect(drawer).toBeHidden();
  await expect(drillsRegion).toBeVisible();
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("button", { name: "Attach as evidence" })).toHaveCount(0);

  // If the session itself has lost workspace administration, the refused attach keeps the drawer with the chosen
  // control; closing it applies the new access, which no longer reads restore drills.
  currentSession = adminControlOwner;
  await page.goto("/settings/workspace?section=server-health");
  await expect(drillsRegion).toBeVisible();
  await drillsRegion.getByRole("link").first().click();
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "Attach as evidence" }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("checkbox", { name: new RegExp(ownedControl.title) }).click();
  nextAttachSession = controlOwner;
  await drawer.getByRole("button", { name: "Attach as evidence" }).click();

  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: new RegExp(ownedControl.title) })).toBeChecked();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();
  await expect(drillsRegion).toHaveCount(0);
});

test("restore drill detail deep link retries transient failure once and shows optional encryption secret state", async ({ page }) => {
  let detailReads = 0;
  const deepLinkedDrill: RestoreDrill = {
    ...sampleDrill,
    id: "99",
    performedAt: "2026-12-07T08:15:00Z",
    recordedAt: "2026-12-07T08:22:00Z",
    verifyRecoveryPassed: true,
    verifyRecoveryReport: {
      database: "current",
      transientSignIn: "absent",
      privateEvidence: "verified",
      encryptionSecret: "secret_required",
    },
  };

  await routeBaseWorkspace(page, admin, () => undefined);
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: { access: admin, identity: { mode: "production", collectionPaused: false } },
  }));
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access: admin, drills: [sampleDrill], nextBefore: null },
  }));
  await page.route("**/api/recovery/drills/99", (route) => {
    detailReads += 1;
    if (detailReads === 1) {
      return route.fulfill({ status: 502, json: { error: "bad_gateway" } });
    }
    return route.fulfill({ json: { access: admin, drill: deepLinkedDrill } });
  });

  await page.goto("/settings/workspace?peek=drill:99");

  const peek = page.getByRole("dialog", { name: "Restore drill" });
  await expect(peek).toBeVisible();
  await expect(peek.locator(`time[datetime="${deepLinkedDrill.performedAt}"]`)).toHaveCount(1);
  expect(detailReads).toBe(2);

  const encryptionTerm = peek.getByRole("term").filter({ hasText: /^Encryption$/ });
  await expect(encryptionTerm).toHaveCount(1);
  await expect(encryptionTerm.locator("+ dd")).not.toBeEmpty();

  // Opening a drill whose report omits encryptionSecret does not render an Encryption check row.
  await peek.getByRole("button", { name: "Back to Server health", exact: true }).click();
  await expect(peek).toBeHidden();
  await page.getByRole("region", { name: "Restore drills" }).getByRole("link").first().click();
  await expect(peek).toBeVisible();
  await expect(peek.locator(`time[datetime="${sampleDrill.performedAt}"]`)).toHaveCount(1);
  await expect(peek.getByRole("term").filter({ hasText: /^Encryption$/ })).toHaveCount(0);
});

test("a refused attach keeps the drawer with the chosen control, and the retry after signing in again attaches it", async ({ page }) => {
  await routeBaseWorkspace(page, admin, () => undefined);
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: { access: admin, identity: { mode: "production", collectionPaused: false } },
  }));
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access: admin, drills: [sampleDrill], nextBefore: null },
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: admin, controls: [sampleControl], nextBefore: null, hasMore: false, owners: [sampleControl.owner] },
  }));
  const refusal = await refusedSave(page, admin);
  await page.route(/\/api\/controls\/([^/]+)\/restore-drills$/, (route) => refusal.answer(route, () => route.fulfill({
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
  })));

  await page.goto("/settings/workspace?section=server-health");
  await page.getByRole("region", { name: "Restore drills" }).getByRole("link").first().click();
  const peek = page.getByRole("dialog", { name: "Restore drill" });
  await peek.getByRole("button", { name: "Attach as evidence" }).click();
  const drawer = page.getByRole("dialog", { name: "Attach as evidence" });
  const control = drawer.getByRole("checkbox", { name: new RegExp(sampleControl.title) });
  await control.click();

  await refusal.run({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Attach as evidence" }).click(),
    expectKept: () => expect(control).toBeChecked(),
  });
  expect(refusal.bodies.at(-1)).toEqual({
    workspaceId: admin.workspaceId,
    memberId: admin.memberId,
    restoreDrillId: sampleDrill.id,
  });
  await expect(page.getByRole("region", { name: "Restore drills" })).toBeVisible();
});
