import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import { oktaRosterDecisionLabels, type OktaRosterDecisionRecord } from "../src/activity/transport";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { dismissToasts, expectOneToastOnly, notifications } from "./support/toast";

type Connection = components["schemas"]["EntraConnection"];
type Evidence = components["schemas"]["EntraEvidence"];
type Account = components["schemas"]["EntraAccount"];
type Holder = components["schemas"]["EntraRoleHolder"];
type RosterEntry = components["schemas"]["EntraRosterEntry"];
type Difference = components["schemas"]["EntraRosterDifference"];
type ActivityEvent = components["schemas"]["ActivityEvent"];
type LegacyActivityEvent = Omit<ActivityEvent, "controlId" | "controlRevision" | "member" | "actor" | "previousMember" | "reviewer">;

const connectionRoute = /\/api\/connectors\/entra$/;
const rosterRoute = /\/api\/connectors\/entra\/roster\/([^/?]+)$/;
const catalogRoute = /\/api\/test-catalog(?:\?|$)/;
const activityRoute = /\/api\/workspace\/activity(?:\?|$)/;

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const tenant = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const readAt = "2026-12-04T06:00:00Z";
const decidedAt = "2026-12-05T09:05:00Z";

const PRIYA_ID = "11111111-aaaa-4aaa-8aaa-000000000001";
const HANNAH_ID = "11111111-aaaa-4aaa-8aaa-000000000004";
const CHLOE_ID = "22222222-bbbb-4bbb-8bbb-000000000003";
const BREAK_GLASS_ID = "44444444-dddd-4ddd-8ddd-000000000001";
const CARRIED_ID = "55555555-eeee-4eee-8eee-000000000002";

const priyaActor = person("priya-shah", "Priya Shah");
const omarActor = person("omar-patel", "Omar Patel");

const permissions: Connection["permissions"] = [
  { permission: "RoleManagement.Read.Directory", unlocks: "Active directory role assignments and role names", licence: null },
  { permission: "User.Read.All", unlocks: "Whether each account is enabled and whether it is a guest", licence: null },
  { permission: "AuditLog.Read.All", unlocks: "Registration details: MFA capable, MFA registered and the methods registered", licence: "Microsoft Entra ID P1 or P2" },
  { permission: "Policy.Read.All", unlocks: "Security defaults and Conditional Access policies, which say whether MFA is enforced", licence: "Microsoft Entra ID P1" },
];

function makeAccount(objectId: string, overrides: Partial<Account> = {}): Account {
  return {
    objectId,
    displayName: null,
    userPrincipalName: null,
    enabled: true,
    roles: [{ role: "Global Administrator", held: "active", scope: "tenant" }],
    capability: "capable",
    registered: true,
    methods: ["fido2"],
    enforcement: "enforced",
    enforcedBy: "conditional_access",
    policies: ["Require MFA for administrators"],
    outcome: "passed",
    excluded: null,
    accountObservedAt: readAt,
    rolesObservedAt: readAt,
    registrationObservedAt: "2026-12-03T18:30:00Z",
    enforcementObservedAt: readAt,
    ...overrides,
  };
}

function makeRosterEntry(objectId: string, overrides: Partial<RosterEntry> = {}): RosterEntry {
  return {
    objectId,
    displayName: null,
    userPrincipalName: null,
    decision: "expected",
    reason: null,
    expiresOn: null,
    decidedBy: priyaActor,
    decidedAt: "2026-12-04T05:00:00Z",
    ...overrides,
  };
}

const priyaAccount = makeAccount(PRIYA_ID, {
  displayName: "Priya Shah",
  userPrincipalName: "priya.shah@northwind.example",
});

const hannahAccount = makeAccount(HANNAH_ID, {
  displayName: "Hannah Brooks",
  userPrincipalName: "hannah.brooks@northwind.example",
  roles: [],
  outcome: "excluded",
  excluded: "no_role",
});

const chloeHolder: Holder = {
  objectId: CHLOE_ID,
  displayName: "Chloe Martin",
  userPrincipalName: "chloe.martin@northwind.example",
  kind: "not_selected",
  roles: [{ role: "Security Administrator", held: "group", scope: "tenant" }],
  exclusion: null,
};

const priyaRosterEntry = makeRosterEntry(PRIYA_ID, {
  displayName: "Priya Shah",
  userPrincipalName: "priya.shah@northwind.example",
});

const hannahRosterEntry = makeRosterEntry(HANNAH_ID, {
  displayName: "Hannah Brooks",
  userPrincipalName: "hannah.brooks@northwind.example",
});

function makeEvidence(overrides: Partial<Evidence> = {}): Evidence {
  return {
    capability: { satisfied: 1, total: 1 },
    enforcement: { satisfied: 1, total: 1 },
    securityDefaults: false,
    eligibleAssignments: "read",
    registrationDetails: "read",
    conditionalAccess: "read",
    accounts: [priyaAccount],
    otherHolders: [chloeHolder],
    differences: [{ userId: CHLOE_ID, kind: "unexpected" }],
    ...overrides,
  };
}

function makeConnection(overrides: Partial<Connection> = {}, evidenceOverrides: Partial<Evidence> = {}): Connection {
  const roster = overrides.roster ?? [priyaRosterEntry];
  const evidence = makeEvidence(evidenceOverrides);
  const hasDifferences = evidence.differences.length > 0;
  return {
    access: operator,
    configured: true,
    test: { ruleId: "microsoft-entra-id-admin-mfa", title: "Administrator MFA" },
    permissions,
    registrationLagHours: 36,
    tenantId: tenant,
    clientId: "12345678-90ab-cdef-1234-567890abcdef",
    credentialSource: "client_secret",
    selectedAccounts: roster.filter((entry) => entry.decision === "expected").length,
    roster,
    schedule: { enabled: true, intervalHours: 24 },
    health: "verified",
    disconnected: false,
    lastRun: {
      startedAt: "2026-12-04T05:59:00Z",
      finishedAt: readAt,
      complete: !hasDifferences,
      coverage: hasDifferences ? "partial" : "complete",
      signInFailure: null,
      requested: false,
      running: false,
    },
    nextRunAt: "2026-12-05T06:00:00Z",
    result: {
      result: hasDifferences ? "insufficient_evidence" : "passed",
      coverage: hasDifferences ? "partial" : "complete",
      coverageReasons: hasDifferences ? ["unconfirmed_roster"] : [],
      checkedAt: readAt,
      checkId: "check-microsoft-entra-id-admin-mfa-1",
      evidence,
    },
    ...overrides,
  };
}

type RecordedRosterPost = {
  method: string;
  pathname: string;
  objectId: string;
  body: Record<string, unknown>;
};

async function mockSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

async function openEntra(
  page: Page,
  initial: Connection,
  onRosterPost?: (
    route: Route,
    request: RecordedRosterPost,
    state: { current: Connection; set: (next: Connection) => void },
  ) => Promise<void> | void,
) {
  await mockSession(page, operator);
  let current = initial;
  const posts: RecordedRosterPost[] = [];
  const state = {
    get current() {
      return current;
    },
    set(next: Connection) {
      current = next;
    },
  };

  await page.route(connectionRoute, (route) => route.fulfill({ json: current }));
  await page.route(catalogRoute, (route) => route.fulfill({ json: { access: operator, entries: [], unknown: [] } }));
  await page.route(rosterRoute, async (route) => {
    const url = new URL(route.request().url());
    const match = rosterRoute.exec(url.pathname);
    const objectId = decodeURIComponent(match?.[1] ?? "");
    const body = (route.request().postDataJSON() ?? {}) as Record<string, unknown>;
    const recorded: RecordedRosterPost = {
      method: route.request().method(),
      pathname: url.pathname,
      objectId,
      body,
    };
    posts.push(recorded);
    if (onRosterPost) {
      await onRosterPost(route, recorded, state);
      return;
    }
    const change = body.change as "expected" | "excluded" | "removed";
    const reason = typeof body.reason === "string" && body.reason.trim() ? body.reason.trim() : null;
    const expiresOn = typeof body.expiresOn === "string" ? body.expiresOn : null;
    const nextRoster = change === "removed"
      ? current.roster.filter((entry) => entry.objectId !== objectId)
      : [
          ...current.roster.filter((entry) => entry.objectId !== objectId),
          makeRosterEntry(objectId, {
            displayName: objectId === CHLOE_ID ? "Chloe Martin" : objectId === HANNAH_ID ? "Hannah Brooks" : null,
            userPrincipalName: objectId === CHLOE_ID
              ? "chloe.martin@northwind.example"
              : objectId === HANNAH_ID
                ? "hannah.brooks@northwind.example"
                : null,
            decision: change,
            reason,
            expiresOn: change === "excluded" ? expiresOn : null,
            decidedBy: priyaActor,
            decidedAt,
          }),
        ];
    current = {
      ...current,
      roster: nextRoster,
      selectedAccounts: nextRoster.filter((entry) => entry.decision === "expected").length,
    };
    await route.fulfill({ json: current });
  });

  await page.goto("/entra");
  await expect(page.getByRole("heading", { name: "Microsoft Entra ID", level: 1 })).toBeVisible();
  return {
    posts,
    serve: (next: Connection) => {
      current = next;
    },
  };
}

const section = (page: Page, name: string) => page.getByRole("region", { name, exact: true });
const rosterRegion = (page: Page) => section(page, "Administrator roster");
const differencesRegion = (page: Page) => section(page, "Differences");
const rosterTable = (page: Page) => page.getByRole("table", { name: "Administrator roster", exact: true });
const connectionRegion = (page: Page) => section(page, "Connection");
const banners = (page: Page) => page.getByRole("main").locator(".astryx-banner-message");
const rowWith = (container: Locator, text: string) => container.getByRole("row").filter({ hasText: text });
const submitButton = (drawer: Locator) => drawer.locator('button[type="submit"]');

async function openRowActions(container: Locator, text: string) {
  const row = rowWith(container, text);
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: /^Roster actions for / }).click();
}

async function expectNoHorizontalOverflow(page: Page) {
  const { content, viewport } = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(content).toBeLessThanOrEqual(viewport);
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

test("confirms an unexpected discovered role holder and updates roster and selected count", async ({ page }) => {
  const { posts, serve } = await openEntra(page, makeConnection());

  await expect(differencesRegion(page)).toBeVisible();
  await expect(banners(page)).toHaveCount(1);
  await expect(rowWith(differencesRegion(page), "Chloe Martin")).toBeVisible();
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toHaveCount(0);
  await expect(connectionRegion(page)).toContainText("1 account");

  await openRowActions(differencesRegion(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Add to roster", exact: true }).click();

  await expectOneToastOnly(page);
  expect(posts).toHaveLength(1);
  expect(posts[0]!.method).toBe("POST");
  expect(posts[0]!.pathname).toBe(`/api/connectors/entra/roster/${CHLOE_ID}`);
  expect(posts[0]!.body.change).toBe("expected");
  expect(posts[0]!.body.expiresOn ?? null).toBeNull();
  expect(posts[0]!.body).not.toHaveProperty("workspaceId");
  expect(posts[0]!.body).not.toHaveProperty("memberId");

  await expect(rowWith(rosterTable(page), "Chloe Martin")).toBeVisible();
  await expect(connectionRegion(page)).toContainText("2 accounts");

  // Once the next run evaluates the newly confirmed account, differences and the partial-coverage notice clear.
  const chloeAccount = makeAccount(CHLOE_ID, {
    displayName: "Chloe Martin",
    userPrincipalName: "chloe.martin@northwind.example",
    roles: [{ role: "Security Administrator", held: "group", scope: "tenant" }],
  });
  serve(makeConnection(
    {
      roster: [
        priyaRosterEntry,
        makeRosterEntry(CHLOE_ID, {
          displayName: "Chloe Martin",
          userPrincipalName: "chloe.martin@northwind.example",
          decidedAt,
        }),
      ],
    },
    {
      capability: { satisfied: 2, total: 2 },
      enforcement: { satisfied: 2, total: 2 },
      accounts: [priyaAccount, chloeAccount],
      otherHolders: [],
      differences: [],
    },
  ));
  await page.reload();
  await expect(differencesRegion(page)).toHaveCount(0);
  await expect(banners(page)).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toBeVisible();
  await expect(section(page, "Tests")).toContainText("Passed");
});

test("adds an account by Entra object ID via the Add account drawer with GUID validation", async ({ page }) => {
  const emptyConnection = makeConnection({ roster: [], selectedAccounts: 0 }, { accounts: [], otherHolders: [], differences: [] });
  const { posts } = await openEntra(page, emptyConnection);

  await expect(connectionRegion(page)).toContainText("0 accounts");
  await rosterRegion(page).getByRole("button", { name: "Add account", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toBeVisible();

  const objectIdInput = drawer.getByLabel("Object ID");
  const reasonInput = drawer.getByLabel(/Reason/);
  const submit = submitButton(drawer);

  await expect(submit).toBeDisabled();

  for (const invalid of ["not-a-guid", "44444444-dddd-4ddd-8ddd-00000000000", "zzzzzzzz-dddd-4ddd-8ddd-000000000001"]) {
    await objectIdInput.fill(invalid);
    await expect(submit, invalid).toBeDisabled();
  }
  expect(posts).toEqual([]);

  await objectIdInput.fill(`  ${BREAK_GLASS_ID.toUpperCase()}  `);
  await reasonInput.fill("Emergency break-glass account");
  await expect(submit).toBeEnabled();
  await submit.click();

  await expect(drawer).toBeHidden();
  expect(posts).toHaveLength(1);
  expect(posts[0]!.method).toBe("POST");
  expect(posts[0]!.pathname).toBe(`/api/connectors/entra/roster/${BREAK_GLASS_ID}`);
  expect(posts[0]!.body.change).toBe("expected");
  expect(posts[0]!.body.reason).toBe("Emergency break-glass account");
  expect(posts[0]!.body.expiresOn ?? null).toBeNull();
  expect(posts[0]!.body).not.toHaveProperty("workspaceId");
  expect(posts[0]!.body).not.toHaveProperty("memberId");

  const addedRow = rowWith(rosterTable(page), truncateMiddle(BREAK_GLASS_ID));
  await expect(addedRow).toBeVisible();
  await expect(addedRow).toContainText("Emergency break-glass account");
  await expect(addedRow).not.toContainText(BREAK_GLASS_ID);
  await expect(connectionRegion(page)).toContainText("1 account");
});

test("excludes an account with required reason and UTC expiry, changes it, and ends the exclusion", async ({ page }) => {
  const { posts } = await openEntra(page, makeConnection());

  await openRowActions(differencesRegion(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Exclude", exact: true }).click();

  const excludeDrawer = page.getByRole("dialog");
  await expect(excludeDrawer).toBeVisible();
  const reasonInput = excludeDrawer.getByLabel(/Reason/);
  const expiryInput = excludeDrawer.getByLabel("Excluded until (UTC)");
  const submit = submitButton(excludeDrawer);

  // Blank form cannot submit.
  await expect(submit).toBeDisabled();

  // Past UTC date cannot submit.
  await reasonInput.fill("Temporary vendor migration account");
  await expiryInput.fill("2020-01-31");
  await expect(submit).toBeDisabled();

  // Blank reason with valid future date cannot submit.
  await expiryInput.fill("2999-01-31");
  await reasonInput.fill("   ");
  await expect(submit).toBeDisabled();
  expect(posts).toEqual([]);

  // Valid reason and future UTC expiry submits.
  await reasonInput.fill("Temporary vendor migration account");
  await expect(submit).toBeEnabled();
  await submit.click();

  await expect(excludeDrawer).toBeHidden();
  expect(posts).toHaveLength(1);
  expect(posts[0]!.method).toBe("POST");
  expect(posts[0]!.pathname).toBe(`/api/connectors/entra/roster/${CHLOE_ID}`);
  expect(posts[0]!.body).toEqual({
    change: "excluded",
    reason: "Temporary vendor migration account",
    expiresOn: "2999-01-31",
  });

  const chloeRow = rowWith(rosterTable(page), "Chloe Martin");
  await expect(chloeRow).toBeVisible();
  await expect(chloeRow).toContainText("Temporary vendor migration account");
  await expect(chloeRow).toContainText("31 Jan 2999");
  await expect(chloeRow).not.toContainText("2999-01-31");

  // Change exclusion pre-populates existing values and saves the revision.
  await dismissToasts(page);
  await openRowActions(rosterTable(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Change exclusion", exact: true }).click();

  const changeDrawer = page.getByRole("dialog");
  await expect(changeDrawer).toBeVisible();
  await expect(changeDrawer.getByLabel(/Reason/)).toHaveValue("Temporary vendor migration account");
  await expect(changeDrawer.getByLabel("Excluded until (UTC)")).toHaveValue("31 Jan 2999");
  await changeDrawer.getByLabel(/Reason/).fill("Extended vendor migration window");
  await changeDrawer.getByLabel("Excluded until (UTC)").fill("2999-06-30");
  await submitButton(changeDrawer).click();

  await expect(changeDrawer).toBeHidden();
  expect(posts).toHaveLength(2);
  expect(posts[1]!.body).toEqual({
    change: "excluded",
    reason: "Extended vendor migration window",
    expiresOn: "2999-06-30",
  });
  await expect(chloeRow).toContainText("Extended vendor migration window");
  await expect(chloeRow).toContainText("30 Jun 2999");

  // Ending the exclusion sends change: "removed" and clears the roster entry.
  await dismissToasts(page);
  await openRowActions(rosterTable(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "End exclusion", exact: true }).click();

  await expect(rowWith(rosterTable(page), "Chloe Martin")).toHaveCount(0);
  await expect.poll(() => posts.length).toBe(3);
  expect(posts[2]!.pathname).toBe(`/api/connectors/entra/roster/${CHLOE_ID}`);
  expect(posts[2]!.body.change).toBe("removed");
  expect(posts[2]!.body.expiresOn ?? null).toBeNull();
});

test("removes a roster entry from Differences and from the roster table, and shows carried-over entries without an actor avatar", async ({ page }) => {
  const carriedEntry = makeRosterEntry(CARRIED_ID, {
    displayName: "Samir Patel",
    userPrincipalName: "samir.patel@northwind.example",
    reason: "Carried over from the server setting",
    decidedBy: null,
  });
  const differences: Difference[] = [{ userId: HANNAH_ID, kind: "removed" }];
  const { posts } = await openEntra(
    page,
    makeConnection(
      { roster: [priyaRosterEntry, hannahRosterEntry, carriedEntry] },
      { accounts: [priyaAccount, hannahAccount], otherHolders: [], differences },
    ),
  );

  // Carried-over entry shows its reason cleanly without a fake actor person.
  const samirRow = rowWith(rosterTable(page), "Samir Patel");
  const priyaRow = rowWith(rosterTable(page), "priya.shah@northwind.example");
  await expect(samirRow).toBeVisible();
  await expect(samirRow).toContainText("Carried over from the server setting");
  await expect(samirRow.locator(".oc-person")).toHaveCount(1);
  await expect(priyaRow.locator(".oc-person")).toHaveCount(2);

  // Removed-role difference offers Remove from roster (not Add to roster) via MoreMenu.
  await openRowActions(differencesRegion(page), "Hannah Brooks");
  await expect(page.getByRole("menuitem", { name: "Add to roster", exact: true })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();

  await expect(rowWith(rosterTable(page), "Hannah Brooks")).toHaveCount(0);
  await expect(connectionRegion(page)).toContainText("2 accounts");
  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0]!.pathname).toBe(`/api/connectors/entra/roster/${HANNAH_ID}`);
  expect(posts[0]!.body.change).toBe("removed");

  // Confirmed entry can also be removed directly from the Administrator roster table.
  await dismissToasts(page);
  await openRowActions(rosterTable(page), "priya.shah@northwind.example");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();

  await expect(rowWith(rosterTable(page), "priya.shah@northwind.example")).toHaveCount(0);
  await expect(connectionRegion(page)).toContainText("1 account");
  await expect.poll(() => posts.length).toBe(2);
  expect(posts[1]!.pathname).toBe(`/api/connectors/entra/roster/${PRIYA_ID}`);
  expect(posts[1]!.body.change).toBe("removed");
});

test("keeps a single partial-coverage banner for open differences and flags expired exclusions", async ({ page }) => {
  const expiredEntry = makeRosterEntry(CHLOE_ID, {
    displayName: "Chloe Martin",
    userPrincipalName: "chloe.martin@northwind.example",
    decision: "excluded",
    reason: "Expired temporary window",
    expiresOn: "2020-01-31",
  });
  const { serve } = await openEntra(
    page,
    makeConnection(
      { roster: [priyaRosterEntry, expiredEntry] },
      { accounts: [priyaAccount], otherHolders: [chloeHolder], differences: [{ userId: CHLOE_ID, kind: "unexpected" }] },
    ),
  );

  // One warning banner for open differences; never a role="alert".
  await expect(banners(page)).toHaveCount(1);
  await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
  await expect(differencesRegion(page)).toBeVisible();

  // Expired exclusion carries an attention status mark in the roster table.
  const expiredRow = rowWith(rosterTable(page), "Chloe Martin");
  await expect(expiredRow.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(expiredRow).toContainText("31 Jan 2020");

  // Once all differences are decided and reflected in a clean run, Differences and the banner clear.
  const activeExclusion = { objectId: CHLOE_ID, reason: "Renewed exclusion", expiresOn: "2999-01-31" };
  serve(makeConnection(
    {
      roster: [
        priyaRosterEntry,
        makeRosterEntry(CHLOE_ID, {
          displayName: "Chloe Martin",
          userPrincipalName: "chloe.martin@northwind.example",
          decision: "excluded",
          reason: activeExclusion.reason,
          expiresOn: activeExclusion.expiresOn,
        }),
      ],
    },
    {
      accounts: [priyaAccount],
      otherHolders: [{ ...chloeHolder, kind: "excluded", exclusion: activeExclusion }],
      differences: [],
    },
  ));
  await page.reload();

  await expect(differencesRegion(page)).toHaveCount(0);
  await expect(banners(page)).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "Chloe Martin").locator('[data-status-form="attention"]')).toHaveCount(0);
});

test("preserves drawer input on 500 and 409 failures, toasts menu 409 without raw codes, and withdraws screen on 403", async ({ page }) => {
  let replyStatus: 500 | 409 | 403 = 500;
  let replyCode = "internal_error";

  await openEntra(page, makeConnection(), (route) =>
    route.fulfill({ status: replyStatus, json: { error: replyCode } }),
  );

  // Open Exclude drawer and type draft values.
  await openRowActions(differencesRegion(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Exclude", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await drawer.getByLabel(/Reason/).fill("Keep this draft explanation");
  await drawer.getByLabel("Excluded until (UTC)").fill("2999-03-01");

  // 500 surfaces an error alert in the drawer and keeps the typed input.
  const serverErrorResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await submitButton(drawer).click();
  expect((await serverErrorResponse).status()).toBe(500);
  await expect(drawer).toBeVisible();
  const drawerAlert = drawer.locator('.astryx-banner-message[role="alert"]');
  await expect(drawerAlert).toBeVisible();
  const serverErrorText = await drawerAlert.innerText();
  await expect(drawer.getByLabel(/Reason/)).toHaveValue("Keep this draft explanation");
  await expect(drawer.getByLabel("Excluded until (UTC)")).toHaveValue("1 Mar 2999");

  // 409 surfaces a distinct error alert in the drawer without leaking the raw API error code and preserves input.
  replyStatus = 409;
  replyCode = "roster_entry_not_found";
  const conflictResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await submitButton(drawer).click();
  expect((await conflictResponse).status()).toBe(409);
  await expect(drawer).toBeVisible();
  await expect(drawerAlert).toBeVisible();
  await expect(drawerAlert).not.toHaveText(serverErrorText);
  await expect(drawer).not.toContainText("roster_entry_not_found");
  await expect(drawer.getByLabel(/Reason/)).toHaveValue("Keep this draft explanation");
  await expect(drawer.getByLabel("Excluded until (UTC)")).toHaveValue("1 Mar 2999");

  // Discard drawer and verify direct menu removal 409 surfaces a toast without leaking the raw code.
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer).toBeHidden();

  await openRowActions(rosterTable(page), "Priya Shah");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  await expectOneToastOnly(page);
  await expect(notifications(page)).not.toContainText("roster_entry_not_found");
  await expect(rowWith(rosterTable(page), "Priya Shah")).toBeVisible();

  // 403 on a roster mutation goes through the session refusal path and withdraws the screen.
  await dismissToasts(page);
  replyStatus = 403;
  replyCode = "role_not_allowed";
  await openRowActions(rosterTable(page), "Priya Shah");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  await expect(rosterRegion(page)).toHaveCount(0);
  await expect(banners(page)).toHaveCount(1);
});

test("transitions the screen to unavailable instead of wedging on loading when a roster write returns 404", async ({ page }) => {
  await openEntra(page, makeConnection(), (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );

  const notFoundResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await openRowActions(rosterTable(page), "Priya Shah");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  expect((await notFoundResponse).status()).toBe(404);

  await expect(rosterRegion(page)).toHaveCount(0);
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(banners(page)).toHaveCount(1);
  await expect(page.getByRole("main")).toContainText("The Microsoft Entra ID connection is not available");
});

test("supports roster menu actions and drawer submission without horizontal scroll at narrow and desktop widths", { tag: "@narrow" }, async ({ page }) => {
  const { posts } = await openEntra(page, makeConnection());

  await expect(rosterRegion(page)).toBeVisible();
  await expect(differencesRegion(page)).toBeVisible();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  await openRowActions(differencesRegion(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Exclude", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toBeVisible();
  await drawer.getByLabel(/Reason/).fill("Narrow viewport exclusion");
  await drawer.getByLabel("Excluded until (UTC)").fill("2999-05-01");
  await expectNoHorizontalOverflow(page);
  await submitButton(drawer).click();

  await expect(drawer).toBeHidden();
  expect(posts).toHaveLength(1);
  expect(posts[0]!.body).toEqual({
    change: "excluded",
    reason: "Narrow viewport exclusion",
    expiresOn: "2999-05-01",
  });
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toContainText("1 May 2999");
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

const activityFirst = {
  id: "9007199254740995",
  kind: "access_revoked",
  memberId: "former-reviewer",
  recordedAt: "2026-12-02T01:23:45.123456Z",
  checkId: null,
  externalFindingId: null,
  auditEngagementId: null,
  auditItemId: null,
} satisfies LegacyActivityEvent;

const activityTable = (page: Page) => page.getByRole("table", { name: "Activity events", exact: true });
const activityRows = (page: Page) => activityTable(page).getByRole("row").filter({ has: page.getByRole("cell") });
const activityAlert = (page: Page) => page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
const nextActivityPage = (page: Page) =>
  page.getByRole("navigation", { name: "Activity pages", exact: true }).getByRole("button", { name: "Go to next page" });

async function expectRosterDecision(scope: Locator, decision: OktaRosterDecisionRecord) {
  await expect(scope).toContainText(oktaRosterDecisionLabels[decision]);
  for (const [other, label] of Object.entries(oktaRosterDecisionLabels)) {
    if (other !== decision) await expect(scope).not.toContainText(label);
  }
}

test("shows account, decision, reason and expiry on Microsoft Entra ID roster activity rows and peek", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  const entraBase = {
    ...activityFirst,
    kind: "entra_roster_changed",
    memberId: priyaActor.id,
    member: priyaActor,
    actor: null,
    previousMember: null,
    reviewer: null,
  };
  const events = [
    {
      ...entraBase,
      id: "9007199254741043",
      memberId: omarActor.id,
      member: omarActor,
      auditItemId: "83",
      entraAdministrator: "Chloe Martin",
      entraRosterDecision: "removed",
      entraRosterReason: "Migration support finished",
    },
    {
      ...entraBase,
      id: "9007199254741042",
      memberId: omarActor.id,
      member: omarActor,
      auditItemId: "82",
      entraAdministrator: "Chloe Martin",
      entraRosterDecision: "excluded",
      entraRosterReason: "Extended while migration finishes",
      entraRosterExpiresOn: "2999-03-15",
    },
    {
      ...entraBase,
      id: "9007199254741041",
      auditItemId: "81",
      entraAdministrator: "Chloe Martin",
      entraRosterDecision: "excluded",
      entraRosterReason: "Temporary vendor migration account",
      entraRosterExpiresOn: "2999-01-31",
    },
    {
      ...entraBase,
      id: "9007199254741040",
      auditItemId: "80",
      entraAdministrator: "priya.shah@northwind.example",
      entraRosterDecision: "expected",
    },
  ];
  await page.route(activityRoute, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(4);

  // Newest first: removed, changed exclusion, initial exclusion, expected.
  await expectRosterDecision(rows.nth(0), "removed");
  await expect(rows.nth(0)).toContainText("Chloe Martin");
  await expect(rows.nth(0)).toContainText("Omar Patel");
  await expect(rows.nth(0)).toContainText("Migration support finished");
  await expect(rows.nth(0)).not.toContainText("Audit item");

  await expectRosterDecision(rows.nth(1), "excluded");
  await expect(rows.nth(1)).toContainText("Chloe Martin");
  await expect(rows.nth(1)).toContainText("Omar Patel");
  await expect(rows.nth(1)).toContainText("Extended while migration finishes");
  await expect(rows.nth(1)).toContainText("15 Mar 2999");
  await expect(rows.nth(1)).not.toContainText("2999-03-15");
  await expect(rows.nth(1)).not.toContainText("Audit item");

  await expectRosterDecision(rows.nth(2), "excluded");
  await expect(rows.nth(2)).toContainText("Chloe Martin");
  await expect(rows.nth(2)).toContainText("Priya Shah");
  await expect(rows.nth(2)).toContainText("Temporary vendor migration account");
  await expect(rows.nth(2)).toContainText("31 Jan 2999");
  await expect(rows.nth(2)).not.toContainText("2999-01-31");
  await expect(rows.nth(2)).not.toContainText("Audit item");

  await expectRosterDecision(rows.nth(3), "expected");
  await expect(rows.nth(3)).toContainText("priya.shah@northwind.example");
  await expect(rows.nth(3)).not.toContainText("Audit item");
  await expect(activityAlert(page)).toHaveCount(0);

  // Opening an earlier exclusion in Activity peek shows its own reason and formatted expiry.
  await rows.nth(2).getByRole("link", { name: "Microsoft Entra ID roster decision recorded", exact: true }).click();
  const initialPeek = page.getByRole("dialog", { name: "Microsoft Entra ID roster decision recorded" });
  await expect(initialPeek).toBeVisible();
  await expectRosterDecision(initialPeek, "excluded");
  await expect(initialPeek).toContainText("Chloe Martin");
  await expect(initialPeek).toContainText("Temporary vendor migration account");
  await expect(initialPeek).toContainText("31 Jan 2999");
  await expect(initialPeek).not.toContainText("2999-01-31");
  await expect(initialPeek).not.toContainText("Audit item");
  await page.keyboard.press("Escape");
  await expect(initialPeek).toHaveCount(0);

  // Opening the removal event in Activity peek shows the account and removal reason.
  await rows.nth(0).getByRole("link", { name: "Microsoft Entra ID roster decision recorded", exact: true }).click();
  const removedPeek = page.getByRole("dialog", { name: "Microsoft Entra ID roster decision recorded" });
  await expect(removedPeek).toBeVisible();
  await expectRosterDecision(removedPeek, "removed");
  await expect(removedPeek).toContainText("Chloe Martin");
  await expect(removedPeek).toContainText("Migration support finished");
  await expect(removedPeek).not.toContainText("Audit item");
  await expectNoHorizontalOverflow(page);
});

test("rejects Microsoft Entra ID roster activity events with invalid decision, misplaced expiry or wrong kind", async ({ page }) => {
  await mockSession(page, operator);
  const base = {
    ...activityFirst,
    id: "9007199254740994",
    kind: "entra_roster_changed",
    memberId: "invalid-entra-roster-member",
    auditItemId: "81",
  };
  const invalidEvents: readonly Record<string, unknown>[] = [
    { entraAdministrator: "Chloe Martin", entraRosterDecision: "unknown" },
    { entraAdministrator: "Chloe Martin", entraRosterDecision: "excluded", entraRosterExpiresOn: "not-a-date" },
    { entraAdministrator: "Chloe Martin", entraRosterDecision: "excluded", entraRosterReason: "   " },
    { entraAdministrator: "Chloe Martin", entraRosterDecision: "removed", entraRosterExpiresOn: "2999-01-31" },
    { entraAdministrator: "Chloe Martin", entraRosterDecision: "expected", entraRosterExpiresOn: "2999-01-31" },
    { kind: "signed_in", auditItemId: null, entraAdministrator: "Chloe Martin" },
    { kind: "signed_in", auditItemId: null, entraRosterDecision: "expected" },
  ];
  let target: Record<string, unknown> = invalidEvents[0]!;
  await page.route(activityRoute, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({
      json: before === activityFirst.id
        ? { access: operator, events: [{ ...base, ...target }], nextBefore: null }
        : { access: operator, events: [activityFirst], nextBefore: activityFirst.id },
    });
  });

  await page.goto("/activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(table).toContainText("Access revoked");
  for (const [index, invalidEvent] of invalidEvents.entries()) {
    target = invalidEvent;
    const response = page.waitForResponse((item) => new URL(item.url()).searchParams.get("before") === activityFirst.id);
    await (index === 0 ? nextActivityPage(page) : page.getByRole("button", { name: "Retry", exact: true })).click();
    expect((await response).status()).toBe(200);
    await expect(activityAlert(page), JSON.stringify(invalidEvent)).toBeVisible();
    await expect(rows).toHaveCount(1);
    await expect(table).not.toContainText("invalid-entra-roster-member");
  }
});
