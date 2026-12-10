import { expect, test, type Locator, type Page, type Request, type Route } from "@playwright/test";
import { timedRosterDecisionLabels, type TimedRosterDecisionRecord } from "../src/activity/transport";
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
const MARCUS_ID = "11111111-aaaa-4aaa-8aaa-000000000002";
const HANNAH_ID = "11111111-aaaa-4aaa-8aaa-000000000004";
const CHLOE_ID = "22222222-bbbb-4bbb-8bbb-000000000003";
const GUEST_ID = "22222222-bbbb-4bbb-8bbb-000000000001";
const SP_ID = "22222222-bbbb-4bbb-8bbb-000000000002";
const NO_ROLE_EXCLUDED_ID = "33333333-cccc-4ccc-8ccc-000000000005";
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

const marcusAccount = makeAccount(MARCUS_ID, {
  displayName: "Marcus Lee",
  userPrincipalName: "marcus.lee@northwind.example",
  roles: [{ role: "Privileged Role Administrator", held: "eligible", scope: "tenant" }],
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

const guestHolder: Holder = {
  objectId: GUEST_ID,
  displayName: "Jordan Ellis",
  userPrincipalName: null,
  kind: "guest",
  roles: [{ role: "Security Reader", held: "active", scope: "tenant" }],
  exclusion: null,
};

const spHolder: Holder = {
  objectId: SP_ID,
  displayName: "Northwind Provisioning",
  userPrincipalName: null,
  kind: "service_principal",
  roles: [{ role: "User Administrator", held: "active", scope: "tenant" }],
  exclusion: null,
};

const noRoleExcludedHolder: Holder = {
  objectId: NO_ROLE_EXCLUDED_ID,
  displayName: "Devon Park",
  userPrincipalName: "devon.park@northwind.example",
  kind: "excluded",
  roles: [],
  exclusion: { objectId: NO_ROLE_EXCLUDED_ID, reason: "Former administrator", expiresOn: "2999-01-31" },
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
  const nonMemberIds = new Set(
    evidence.otherHolders
      .filter((holder) => holder.kind === "guest" || holder.kind === "service_principal")
      .map((holder) => holder.objectId),
  );
  return {
    access: operator,
    configured: true,
    test: { ruleId: "microsoft-entra-id-admin-mfa", title: "Administrator MFA" },
    permissions,
    registrationLagHours: 36,
    tenantId: tenant,
    clientId: "12345678-90ab-cdef-1234-567890abcdef",
    credentialSource: "client_secret",
    selectedAccounts: roster.filter(
      (entry) => entry.decision === "expected" && !nonMemberIds.has(entry.objectId),
    ).length,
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
  let reads = 0;
  const posts: RecordedRosterPost[] = [];
  const state = {
    get current() {
      return current;
    },
    set(next: Connection) {
      current = next;
    },
  };

  await page.route(connectionRoute, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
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
    const knownAccount = [
      ...current.roster,
      ...(current.result?.evidence?.accounts ?? []),
      ...(current.result?.evidence?.otherHolders ?? []),
    ].find((item) => item.objectId === objectId);
    const nonMemberIds = new Set(
      (current.result?.evidence?.otherHolders ?? [])
        .filter((holder) => holder.kind === "guest" || holder.kind === "service_principal")
        .map((holder) => holder.objectId),
    );
    const nextRoster = change === "removed"
      ? current.roster.filter((entry) => entry.objectId !== objectId)
      : [
          ...current.roster.filter((entry) => entry.objectId !== objectId),
          makeRosterEntry(objectId, {
            displayName: knownAccount?.displayName ?? null,
            userPrincipalName: knownAccount?.userPrincipalName ?? null,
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
      selectedAccounts: nextRoster.filter(
        (entry) => entry.decision === "expected" && !nonMemberIds.has(entry.objectId),
      ).length,
    };
    await route.fulfill({ json: current });
  });

  await page.goto("/entra");
  await expect(page.getByRole("heading", { name: "Microsoft Entra ID", level: 1 })).toBeVisible();
  return {
    posts,
    connectionReads: () => reads,
    serve: (next: Connection) => {
      current = next;
    },
  };
}

const section = (page: Page, name: string) => page.getByRole("region", { name, exact: true });
const rosterRegion = (page: Page) => section(page, "Administrator roster");
const differencesRegion = (page: Page) => section(page, "Differences");
const rosterTable = (page: Page) => page.getByRole("table", { name: "Administrator roster", exact: true });
const otherHoldersTable = (page: Page) => page.getByRole("table", { name: "Other role holders", exact: true });
const banners = (page: Page) => page.getByRole("main").locator(".astryx-banner-message");
const rowWith = (container: Locator, text: string) => container.getByRole("row").filter({ hasText: text });
const submitButton = (drawer: Locator) => drawer.locator('button[type="submit"]');
const isNarrowScreen = (page: Page) => (page.viewportSize()?.width ?? 1440) < 640;

async function normalizedText(locator: Locator): Promise<string> {
  return (await locator.innerText()).replace(/\s+/g, " ").trim();
}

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

test("confirms an unexpected discovered role holder, keeps Tests above Administrator roster, and updates roster summary", async ({ page }) => {
  const { posts, serve } = await openEntra(page, makeConnection());

  // Pattern 18 section order: Tests precedes Administrator roster in DOM order.
  await expect(section(page, "Tests")).toBeVisible();
  await expect(rosterRegion(page)).toBeVisible();
  const testsPrecedesRoster = await page.getByRole("main").evaluate((root) => {
    const headings = Array.from(root.querySelectorAll("h2"));
    const testsSection = headings.find((heading) => heading.textContent?.trim() === "Tests")?.closest("section");
    const rosterSection = headings.find((heading) => heading.textContent?.trim() === "Administrator roster")?.closest("section");
    return Boolean(
      testsSection
        && rosterSection
        && (testsSection.compareDocumentPosition(rosterSection) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0,
    );
  });
  expect(testsPrecedesRoster).toBe(true);

  await expect(differencesRegion(page)).toBeVisible();
  await expect(banners(page)).toHaveCount(1);
  const chloeDifference = rowWith(differencesRegion(page), "Chloe Martin");
  await expect(chloeDifference).toBeVisible();
  await expect(chloeDifference).toContainText("Security Administrator (through a group)");
  await expect(rowWith(rosterTable(page), "Priya Shah")).toContainText("Global Administrator");
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toHaveCount(0);
  await expect(rosterRegion(page)).toContainText("1 checked");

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
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toContainText("Security Administrator (through a group)");
  await expect(rosterRegion(page)).toContainText("2 checked");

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

test("adds discovered member role holders via Add account picker without GUID input and hides button when none remain", async ({ page }) => {
  const { posts, serve, connectionReads } = await openEntra(
    page,
    makeConnection(
      { roster: [priyaRosterEntry] },
      {
        accounts: [priyaAccount, marcusAccount, hannahAccount],
        otherHolders: [chloeHolder, guestHolder, spHolder, noRoleExcludedHolder],
        differences: [{ userId: CHLOE_ID, kind: "unexpected" }],
      },
    ),
  );

  await expect(rosterRegion(page)).toContainText("1 checked");
  await rosterRegion(page).getByRole("button", { name: "Add account", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toBeVisible();

  // Picker offers discovered role holders via RadioList with zero manual Object ID text input.
  await expect(drawer.getByLabel(/Object ID/i)).toHaveCount(0);
  await expect(drawer.getByRole("textbox")).toHaveCount(1);
  const administratorGroup = drawer.getByRole("radiogroup", { name: /^Administrator/ });
  await expect(administratorGroup).toBeVisible();
  await expect(administratorGroup.getByRole("radio")).toHaveCount(2);

  // Only eligible member role holders not already expected appear, with name, UPN, roles, and truncated ID.
  await expect(administratorGroup).toContainText("Chloe Martin");
  await expect(administratorGroup).toContainText("chloe.martin@northwind.example");
  await expect(administratorGroup).toContainText("Security Administrator (through a group)");
  await expect(administratorGroup).toContainText(truncateMiddle(CHLOE_ID));
  await expect(administratorGroup).not.toContainText(CHLOE_ID);
  await expect(administratorGroup).toContainText("Marcus Lee");
  await expect(administratorGroup).toContainText("marcus.lee@northwind.example");
  await expect(administratorGroup).toContainText("Privileged Role Administrator (eligible through PIM)");
  await expect(administratorGroup).toContainText(truncateMiddle(MARCUS_ID));
  await expect(administratorGroup).not.toContainText(MARCUS_ID);

  // Already-expected members, guests, service principals, and no-role/excluded-no-role accounts are never offered.
  for (const excluded of ["Priya Shah", "Jordan Ellis", "Northwind Provisioning", "Hannah Brooks", "Devon Park"]) {
    await expect(administratorGroup).not.toContainText(excluded);
  }

  const submit = submitButton(drawer);
  await expect(submit).toBeDisabled();
  expect(posts).toEqual([]);

  // Select Chloe Martin with an optional reason and submit.
  await drawer.getByRole("radio", { name: /Chloe Martin/ }).check();
  await drawer.getByLabel(/Reason/).fill("Confirmed security administrator");
  await expect(submit).toBeEnabled();
  await submit.click();

  await expect(drawer).toBeHidden();
  expect(posts).toHaveLength(1);
  expect(posts[0]!.method).toBe("POST");
  expect(posts[0]!.pathname).toBe(`/api/connectors/entra/roster/${CHLOE_ID}`);
  expect(posts[0]!.body).toEqual({
    change: "expected",
    reason: "Confirmed security administrator",
  });

  const chloeRow = rowWith(rosterTable(page), "Chloe Martin");
  await expect(chloeRow).toBeVisible();
  await expect(chloeRow).toContainText("Confirmed security administrator");
  await expect(rosterRegion(page)).toContainText("2 checked");

  // Re-open Add account: only Marcus Lee remains, optional reason may be left blank.
  await dismissToasts(page);
  await rosterRegion(page).getByRole("button", { name: "Add account", exact: true }).click();
  const secondDrawer = page.getByRole("dialog");
  await expect(secondDrawer.getByRole("radio")).toHaveCount(1);
  await secondDrawer.getByRole("radio", { name: /Marcus Lee/ }).check();
  await submitButton(secondDrawer).click();

  await expect(secondDrawer).toBeHidden();
  expect(posts).toHaveLength(2);
  expect(posts[1]!.pathname).toBe(`/api/connectors/entra/roster/${MARCUS_ID}`);
  expect(posts[1]!.body).toEqual({ change: "expected" });
  await expect(rosterRegion(page)).toContainText("3 checked");

  // Once 0 eligible candidates remain (even with Guests, SPs, and no-role accounts present), Add account is hidden.
  await expect(rosterRegion(page).getByRole("button", { name: "Add account", exact: true })).toHaveCount(0);

  // If a selected candidate disappears during a background refetch, Submit disables and Cancel closes without a discard prompt.
  serve(makeConnection(
    { roster: [priyaRosterEntry] },
    {
      accounts: [priyaAccount, marcusAccount],
      otherHolders: [chloeHolder],
      differences: [{ userId: CHLOE_ID, kind: "unexpected" }],
    },
  ));
  await page.reload();
  await rosterRegion(page).getByRole("button", { name: "Add account", exact: true }).click();
  const staleDrawer = page.getByRole("dialog");
  await expect(staleDrawer).toBeVisible();
  await staleDrawer.getByRole("radio", { name: /Chloe Martin/ }).check();
  await expect(submitButton(staleDrawer)).toBeEnabled();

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
      accounts: [priyaAccount, marcusAccount],
      otherHolders: [chloeHolder],
      differences: [],
    },
  ));
  const readsBeforeRefetch = connectionReads();
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => connectionReads()).toBeGreaterThan(readsBeforeRefetch);
  await expect(staleDrawer.getByRole("radio", { name: /Chloe Martin/ })).toHaveCount(0);
  await expect(submitButton(staleDrawer)).toBeDisabled();
  await staleDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(staleDrawer).toBeHidden();

  // Before the first run, Add account is also hidden and the empty state is shown.
  serve(makeConnection({ roster: [], selectedAccounts: 0, lastRun: null, result: null }));
  await page.reload();
  await expect(rosterRegion(page)).toContainText("No accounts yet");
  await expect(rosterRegion(page).getByRole("button", { name: "Add account", exact: true })).toHaveCount(0);
});

test("shows guests and service principals in the roster as not evaluated in Confirmed roster and Differences and only allows confirmed removal", async ({ page }) => {
  const guestRosterEntry = makeRosterEntry(GUEST_ID, {
    displayName: "Jordan Ellis",
    reason: "Carried over from the server setting",
    decidedBy: null,
  });
  const spRosterEntry = makeRosterEntry(SP_ID, {
    displayName: "Northwind Provisioning",
  });
  const { posts, serve } = await openEntra(
    page,
    makeConnection(
      { roster: [priyaRosterEntry, guestRosterEntry, spRosterEntry] },
      {
        accounts: [priyaAccount],
        otherHolders: [guestHolder, spHolder],
        differences: [
          { userId: GUEST_ID, kind: "removed" },
          { userId: SP_ID, kind: "removed" },
        ],
      },
    ),
  );

  // Guests and service principals count as not evaluated, never checked, and Add account is hidden.
  await expect(rosterRegion(page)).toContainText("1 checked · 2 not evaluated");
  await expect(rosterRegion(page)).not.toContainText("3 checked");
  await expect(rosterRegion(page).getByRole("button", { name: "Add account", exact: true })).toHaveCount(0);

  // In Confirmed roster, neither Guest nor Service Principal shows Checked; both show attention + Not evaluated + kind.
  const guestRosterRow = rowWith(rosterTable(page), "Jordan Ellis");
  await expect(guestRosterRow.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(guestRosterRow).toContainText("Not evaluated");
  await expect(guestRosterRow).toContainText("Guest account");
  await expect(guestRosterRow).not.toContainText("Checked");

  const spRosterRow = rowWith(rosterTable(page), "Northwind Provisioning");
  await expect(spRosterRow.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(spRosterRow).toContainText("Not evaluated");
  await expect(spRosterRow).toContainText("Service principal");
  await expect(spRosterRow).not.toContainText("Checked");

  // Confirmed roster menu for a non-member offers only Remove from roster.
  await openRowActions(rosterTable(page), "Northwind Provisioning");
  await expect(page.getByRole("menuitem", { name: "Remove from roster", exact: true })).toBeVisible();
  for (const forbidden of ["Add to roster", "Exclude", "Change exclusion", "End exclusion"]) {
    await expect(page.getByRole("menuitem", { name: forbidden, exact: true })).toHaveCount(0);
  }
  await page.keyboard.press("Escape");

  // In Differences, Guests and Service Principals show Not evaluated + kind, never Holds no role.
  const guestDiffRow = rowWith(differencesRegion(page), "Jordan Ellis");
  await expect(guestDiffRow.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(guestDiffRow).toContainText("Not evaluated");
  await expect(guestDiffRow).toContainText("Guest account");
  await expect(guestDiffRow).not.toContainText("Holds no role");

  const spDiffRow = rowWith(differencesRegion(page), "Northwind Provisioning");
  await expect(spDiffRow.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(spDiffRow).toContainText("Not evaluated");
  await expect(spDiffRow).toContainText("Service principal");
  await expect(spDiffRow).not.toContainText("Holds no role");

  // Removing a Guest from Differences offers only Remove from roster, gated by ConfirmDialog.
  await openRowActions(differencesRegion(page), "Jordan Ellis");
  await expect(page.getByRole("menuitem", { name: "Remove from roster", exact: true })).toBeVisible();
  for (const forbidden of ["Add to roster", "Exclude", "Change exclusion"]) {
    await expect(page.getByRole("menuitem", { name: forbidden, exact: true })).toHaveCount(0);
  }
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();

  const cancelDialog = page.getByRole("alertdialog", { name: /Jordan Ellis/ });
  await expect(cancelDialog).toBeVisible();
  await cancelDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  expect(posts).toEqual([]);
  await expect(rowWith(rosterTable(page), "Jordan Ellis")).toBeVisible();

  // Confirming removal fires POST { change: "removed" }, updates summary meta, and leaves no menu in Differences.
  await openRowActions(differencesRegion(page), "Jordan Ellis");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  const confirmDialog = page.getByRole("alertdialog", { name: /Jordan Ellis/ });
  await expect(confirmDialog).toBeVisible();
  await confirmDialog.getByRole("button", { name: "Remove from roster", exact: true }).click();

  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "Jordan Ellis")).toHaveCount(0);
  await expect(rosterRegion(page)).toContainText("1 checked · 1 not evaluated");
  expect(posts).toHaveLength(1);
  expect(posts[0]!.pathname).toBe(`/api/connectors/entra/roster/${GUEST_ID}`);
  expect(posts[0]!.body.change).toBe("removed");
  await expect(guestDiffRow.getByRole("button", { name: /^Roster actions for / })).toHaveCount(0);

  // An excluded Service Principal in roster also renders Not evaluated (never Excluded) and offers only confirmed End exclusion.
  const excludedSpEntry = makeRosterEntry(SP_ID, {
    displayName: "Northwind Provisioning",
    decision: "excluded",
    reason: "Legacy automation entry",
    expiresOn: "2999-01-31",
  });
  serve(makeConnection(
    { roster: [priyaRosterEntry, excludedSpEntry] },
    {
      accounts: [priyaAccount],
      otherHolders: [spHolder],
      differences: [{ userId: SP_ID, kind: "removed" }],
    },
  ));
  await page.reload();

  await expect(rosterRegion(page)).toContainText("1 checked · 1 not evaluated");
  await expect(rosterRegion(page)).not.toContainText("1 excluded");
  const excludedSpRow = rowWith(rosterTable(page), "Northwind Provisioning");
  await expect(excludedSpRow.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(excludedSpRow).toContainText("Not evaluated");
  await expect(excludedSpRow).toContainText("Service principal");
  await expect(excludedSpRow).not.toContainText("Excluded");

  await openRowActions(rosterTable(page), "Northwind Provisioning");
  await expect(page.getByRole("menuitem", { name: "End exclusion", exact: true })).toBeVisible();
  for (const forbidden of ["Add to roster", "Exclude", "Change exclusion", "Remove from roster"]) {
    await expect(page.getByRole("menuitem", { name: forbidden, exact: true })).toHaveCount(0);
  }
  await page.getByRole("menuitem", { name: "End exclusion", exact: true }).click();

  const cancelSpEndDialog = page.getByRole("alertdialog", { name: /Northwind Provisioning/ });
  await expect(cancelSpEndDialog).toBeVisible();
  await cancelSpEndDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  expect(posts).toHaveLength(1);

  await openRowActions(rosterTable(page), "Northwind Provisioning");
  await page.getByRole("menuitem", { name: "End exclusion", exact: true }).click();
  const confirmSpEndDialog = page.getByRole("alertdialog", { name: /Northwind Provisioning/ });
  await expect(confirmSpEndDialog).toBeVisible();
  await confirmSpEndDialog.getByRole("button", { name: "End exclusion", exact: true }).click();

  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "Northwind Provisioning")).toHaveCount(0);
  expect(posts).toHaveLength(2);
  expect(posts[1]!.pathname).toBe(`/api/connectors/entra/roster/${SP_ID}`);
  expect(posts[1]!.body.change).toBe("removed");
});

test("excludes an account with required reason and UTC expiry, shows held roles, changes it, and confirms ending the exclusion", async ({ page }) => {
  const chloeWithPim: Holder = {
    ...chloeHolder,
    roles: [
      { role: "Privileged Role Administrator", held: "eligible", scope: "tenant" },
      { role: "Security Administrator", held: "group", scope: "tenant" },
    ],
  };
  const { posts } = await openEntra(
    page,
    makeConnection(
      { roster: [priyaRosterEntry] },
      { accounts: [priyaAccount], otherHolders: [chloeWithPim], differences: [{ userId: CHLOE_ID, kind: "unexpected" }] },
    ),
  );

  // Observed Entra roles appear in Confirmed roster, Differences, and the Exclude drawer.
  await expect(rowWith(rosterTable(page), "Priya Shah")).toContainText("Global Administrator");
  const chloeDiffRow = rowWith(differencesRegion(page), "Chloe Martin");
  await expect(chloeDiffRow).toContainText("Privileged Role Administrator (eligible through PIM)");
  await expect(chloeDiffRow).toContainText("Security Administrator (through a group)");

  await openRowActions(differencesRegion(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Exclude", exact: true }).click();

  const excludeDrawer = page.getByRole("dialog");
  await expect(excludeDrawer).toBeVisible();
  await expect(excludeDrawer).toContainText("Privileged Role Administrator (eligible through PIM)");
  await expect(excludeDrawer).toContainText("Security Administrator (through a group)");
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
  await expect(chloeRow).toContainText("Privileged Role Administrator (eligible through PIM)");
  await expect(chloeRow).toContainText("Temporary vendor migration account");
  await expect(chloeRow).toContainText("31 Jan 2999");
  await expect(chloeRow).not.toContainText("2999-01-31");

  // Change exclusion pre-populates existing values and saves the revision.
  await dismissToasts(page);
  await openRowActions(rosterTable(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Change exclusion", exact: true }).click();

  const changeDrawer = page.getByRole("dialog");
  await expect(changeDrawer).toBeVisible();
  await expect(changeDrawer).toContainText("Privileged Role Administrator (eligible through PIM)");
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

  // Ending the exclusion opens ConfirmDialog; Cancel fires 0 POSTs, Confirm sends change: "removed".
  await dismissToasts(page);
  await openRowActions(rosterTable(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "End exclusion", exact: true }).click();

  const cancelEndDialog = page.getByRole("alertdialog", { name: /Chloe Martin/ });
  await expect(cancelEndDialog).toBeVisible();
  await cancelEndDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  expect(posts).toHaveLength(2);
  await expect(chloeRow).toBeVisible();

  await openRowActions(rosterTable(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "End exclusion", exact: true }).click();
  const confirmEndDialog = page.getByRole("alertdialog", { name: /Chloe Martin/ });
  await expect(confirmEndDialog).toBeVisible();
  await confirmEndDialog.getByRole("button", { name: "End exclusion", exact: true }).click();

  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toHaveCount(0);
  await expect.poll(() => posts.length).toBe(3);
  expect(posts[2]!.pathname).toBe(`/api/connectors/entra/roster/${CHLOE_ID}`);
  expect(posts[2]!.body.change).toBe("removed");
  expect(posts[2]!.body.expiresOn ?? null).toBeNull();
});

test("confirms removing a roster entry from Differences and from the roster table, and shows carried-over entries without an actor avatar", async ({ page }) => {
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

  // Removed-role difference offers Remove from roster (not Add to roster) via MoreMenu, gated by ConfirmDialog.
  await openRowActions(differencesRegion(page), "Hannah Brooks");
  await expect(page.getByRole("menuitem", { name: "Add to roster", exact: true })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();

  const cancelHannahDialog = page.getByRole("alertdialog", { name: /Hannah Brooks/ });
  await expect(cancelHannahDialog).toBeVisible();
  await cancelHannahDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  expect(posts).toEqual([]);
  await expect(rowWith(rosterTable(page), "Hannah Brooks")).toBeVisible();

  await openRowActions(differencesRegion(page), "Hannah Brooks");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  const confirmHannahDialog = page.getByRole("alertdialog", { name: /Hannah Brooks/ });
  await expect(confirmHannahDialog).toBeVisible();
  await confirmHannahDialog.getByRole("button", { name: "Remove from roster", exact: true }).click();

  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "Hannah Brooks")).toHaveCount(0);
  await expect(rosterRegion(page)).toContainText("2 checked");
  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0]!.pathname).toBe(`/api/connectors/entra/roster/${HANNAH_ID}`);
  expect(posts[0]!.body.change).toBe("removed");

  // Confirmed entry can also be removed directly from the Administrator roster table after confirmation.
  await dismissToasts(page);
  await openRowActions(rosterTable(page), "priya.shah@northwind.example");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  const confirmPriyaDialog = page.getByRole("alertdialog", { name: /Priya Shah/ });
  await expect(confirmPriyaDialog).toBeVisible();
  await confirmPriyaDialog.getByRole("button", { name: "Remove from roster", exact: true }).click();

  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "priya.shah@northwind.example")).toHaveCount(0);
  await expect(rosterRegion(page)).toContainText("1 checked");
  await expect.poll(() => posts.length).toBe(2);
  expect(posts[1]!.pathname).toBe(`/api/connectors/entra/roster/${PRIYA_ID}`);
  expect(posts[1]!.body.change).toBe("removed");
});

test("keeps a single partial-coverage banner for open differences, distinguishes expired exclusions in summary meta, and formats excluded Other role holders", async ({ page }) => {
  const expiredEntry = makeRosterEntry(CHLOE_ID, {
    displayName: "Chloe Martin",
    userPrincipalName: "chloe.martin@northwind.example",
    decision: "excluded",
    reason: "Expired temporary window",
    expiresOn: "2020-01-31",
  });
  const { posts, serve } = await openEntra(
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
  await expect(rowWith(differencesRegion(page), "Chloe Martin")).toBeVisible();

  // Summary meta counts expired exclusions separately from active exclusions.
  await expect(rosterRegion(page)).toContainText("1 checked · 1 expired exclusion");
  await expect(rosterRegion(page)).not.toContainText("1 excluded");

  // Expired exclusion carries an attention status mark in the roster table.
  const expiredRow = rowWith(rosterTable(page), "Chloe Martin");
  await expect(expiredRow.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(expiredRow).toContainText("31 Jan 2020");

  // Opening Change exclusion on an expired row starts with Submit disabled and closes cleanly without a discard prompt.
  await openRowActions(rosterTable(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Change exclusion", exact: true }).click();
  const expiredChangeDrawer = page.getByRole("dialog");
  await expect(expiredChangeDrawer).toBeVisible();
  await expect(submitButton(expiredChangeDrawer)).toBeDisabled();
  await expiredChangeDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(expiredChangeDrawer).toBeHidden();
  expect(posts).toEqual([]);

  // Reopening and setting a future UTC date enables Submit and saves the renewed exclusion.
  await openRowActions(rosterTable(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Change exclusion", exact: true }).click();
  const renewDrawer = page.getByRole("dialog");
  await expect(renewDrawer).toBeVisible();
  await expect(submitButton(renewDrawer)).toBeDisabled();
  await renewDrawer.getByLabel("Excluded until (UTC)").fill("2999-01-31");
  await expect(submitButton(renewDrawer)).toBeEnabled();
  await submitButton(renewDrawer).click();
  await expect(renewDrawer).toBeHidden();
  expect(posts).toHaveLength(1);
  expect(posts[0]!.pathname).toBe(`/api/connectors/entra/roster/${CHLOE_ID}`);
  expect(posts[0]!.body).toEqual({
    change: "excluded",
    reason: "Expired temporary window",
    expiresOn: "2999-01-31",
  });
  await expect(rosterRegion(page)).toContainText("1 checked · 1 excluded");
  await expect(rosterRegion(page)).not.toContainText("expired exclusion");
  await expect(rowWith(rosterTable(page), "Chloe Martin").locator('[data-status-form="attention"]')).toHaveCount(0);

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
  await expect(rosterRegion(page)).toContainText("1 checked · 1 excluded");
  await expect(rosterRegion(page)).not.toContainText("expired exclusion");
  await expect(rowWith(rosterTable(page), "Chloe Martin").locator('[data-status-form="attention"]')).toHaveCount(0);

  // Excluded row in Other role holders renders the formatted UTC date (never raw ISO) and the reason.
  const excludedOtherRow = rowWith(otherHoldersTable(page), "Chloe Martin");
  await expect(excludedOtherRow).toBeVisible();
  await expect(excludedOtherRow).toContainText("31 Jan 2999");
  await expect(excludedOtherRow).not.toContainText("2999-01-31");
  await expect(excludedOtherRow).toContainText("Renewed exclusion");
});

test("preserves drawer input across 500, 400 and 409 failures, clears errors on reopen, recovers on retry, syncs 409 via refetch, and withdraws on 403", async ({ page }) => {
  let replyMode:
    | { kind: "error"; status: 500 | 400 | 409 | 403; code: string }
    | { kind: "ok" } = { kind: "error", status: 500, code: "internal_error" };

  const { serve, connectionReads } = await openEntra(page, makeConnection(), async (route, request, state) => {
    if (replyMode.kind === "error") {
      await route.fulfill({ status: replyMode.status, json: { error: replyMode.code } });
      return;
    }
    const reason = typeof request.body.reason === "string" ? request.body.reason : null;
    const expiresOn = typeof request.body.expiresOn === "string" ? request.body.expiresOn : null;
    const nextRoster = [
      ...state.current.roster.filter((entry) => entry.objectId !== request.objectId),
      makeRosterEntry(request.objectId, {
        displayName: "Chloe Martin",
        userPrincipalName: "chloe.martin@northwind.example",
        decision: "excluded",
        reason,
        expiresOn,
        decidedBy: priyaActor,
        decidedAt,
      }),
    ];
    const next: Connection = { ...state.current, roster: nextRoster };
    state.set(next);
    await route.fulfill({ json: next });
  });

  // Open Exclude drawer and type draft values.
  await openRowActions(differencesRegion(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Exclude", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await drawer.getByLabel(/Reason/).fill("Keep this draft explanation");
  await drawer.getByLabel("Excluded until (UTC)").fill("2999-03-01");

  // 500 surfaces an error alert in the drawer and keeps the typed input without leaking the raw code.
  const serverErrorResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await submitButton(drawer).click();
  expect((await serverErrorResponse).status()).toBe(500);
  await expect(drawer).toBeVisible();
  const drawerAlert = drawer.locator('.astryx-banner-message[role="alert"]');
  await expect(drawerAlert).toBeVisible();
  const serverErrorText = await normalizedText(drawerAlert);
  await expect(drawer).not.toContainText("internal_error");
  await expect(drawer.getByLabel(/Reason/)).toHaveValue("Keep this draft explanation");
  await expect(drawer.getByLabel("Excluded until (UTC)")).toHaveValue("1 Mar 2999");

  // 400 surfaces a distinct inline error alert in the drawer, preserves draft input, and leaks no raw code.
  replyMode = { kind: "error", status: 400, code: "invalid_request" };
  const badRequestResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await submitButton(drawer).click();
  expect((await badRequestResponse).status()).toBe(400);
  await expect(drawer).toBeVisible();
  await expect(drawerAlert).toBeVisible();
  await expect.poll(() => normalizedText(drawerAlert)).not.toBe(serverErrorText);
  const badRequestText = await normalizedText(drawerAlert);
  await expect(drawer).not.toContainText("invalid_request");
  await expect(drawer.getByLabel(/Reason/)).toHaveValue("Keep this draft explanation");
  await expect(drawer.getByLabel("Excluded until (UTC)")).toHaveValue("1 Mar 2999");

  // 409 surfaces a distinct error alert in the drawer without leaking the raw API error code and preserves input.
  replyMode = { kind: "error", status: 409, code: "roster_entry_not_found" };
  const conflictResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await submitButton(drawer).click();
  expect((await conflictResponse).status()).toBe(409);
  await expect(drawer).toBeVisible();
  await expect(drawerAlert).toBeVisible();
  await expect.poll(async () => {
    const text = await normalizedText(drawerAlert);
    return text !== serverErrorText && text !== badRequestText;
  }).toBe(true);
  await expect(drawer).not.toContainText("roster_entry_not_found");
  await expect(drawer.getByLabel(/Reason/)).toHaveValue("Keep this draft explanation");
  await expect(drawer.getByLabel("Excluded until (UTC)")).toHaveValue("1 Mar 2999");

  // Dismissing the drawer after an error and reopening it shows 0 error alerts.
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer).toBeHidden();

  await openRowActions(differencesRegion(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Exclude", exact: true }).click();
  const reopenedDrawer = page.getByRole("dialog");
  await expect(reopenedDrawer).toBeVisible();
  const reopenedAlert = reopenedDrawer.locator('.astryx-banner-message[role="alert"]');
  await expect(reopenedAlert).toHaveCount(0);

  // Post-500 drawer retry to 200 closes the drawer and updates the roster with the preserved draft input.
  await reopenedDrawer.getByLabel(/Reason/).fill("Recovered after server error");
  await reopenedDrawer.getByLabel("Excluded until (UTC)").fill("2999-03-01");
  replyMode = { kind: "error", status: 500, code: "internal_error" };
  const retryFailResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await submitButton(reopenedDrawer).click();
  expect((await retryFailResponse).status()).toBe(500);
  await expect(reopenedAlert).toBeVisible();

  replyMode = { kind: "ok" };
  const retrySuccessResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await submitButton(reopenedDrawer).click();
  expect((await retrySuccessResponse).status()).toBe(200);
  await expect(reopenedDrawer).toBeHidden();
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toContainText("Recovered after server error");
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toContainText("1 Mar 2999");

  // 409 on quick menu action (Add to roster) toasts without leaking raw code and refetches fresh server state.
  await dismissToasts(page);
  const syncedChloeEntry = makeRosterEntry(CHLOE_ID, {
    displayName: "Chloe Martin",
    userPrincipalName: "chloe.martin@northwind.example",
    reason: "Confirmed by another operator",
    decidedAt,
  });
  serve(makeConnection(
    { roster: [priyaRosterEntry, syncedChloeEntry] },
    { accounts: [priyaAccount], otherHolders: [chloeHolder], differences: [] },
  ));
  replyMode = { kind: "error", status: 409, code: "roster_entry_not_found" };
  const readsBeforeQuickConflict = connectionReads();
  await openRowActions(differencesRegion(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Add to roster", exact: true }).click();
  await expectOneToastOnly(page);
  await expect(notifications(page)).not.toContainText("roster_entry_not_found");
  await expect.poll(() => connectionReads()).toBeGreaterThan(readsBeforeQuickConflict);
  await expect(differencesRegion(page)).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toContainText("Confirmed by another operator");

  // ConfirmDialog removal shows inline errors on 500 and 409, and 409 refetches fresh server state cleanly.
  await dismissToasts(page);
  await openRowActions(rosterTable(page), "priya.shah@northwind.example");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  const confirmDialog = page.getByRole("alertdialog", { name: /Priya Shah/ });
  await expect(confirmDialog).toBeVisible();
  const initialConfirmText = await normalizedText(confirmDialog);

  replyMode = { kind: "error", status: 500, code: "internal_error" };
  const confirmServerError = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await confirmDialog.getByRole("button", { name: "Remove from roster", exact: true }).click();
  expect((await confirmServerError).status()).toBe(500);
  await expect(confirmDialog).toBeVisible();
  await expect.poll(() => normalizedText(confirmDialog)).not.toBe(initialConfirmText);
  await expect(confirmDialog).not.toContainText("internal_error");
  const confirmServerErrorText = await normalizedText(confirmDialog);

  serve(makeConnection(
    { roster: [syncedChloeEntry] },
    { accounts: [priyaAccount], otherHolders: [chloeHolder], differences: [] },
  ));
  replyMode = { kind: "error", status: 409, code: "roster_entry_not_found" };
  const readsBeforeConfirmConflict = connectionReads();
  const confirmConflict = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await confirmDialog.getByRole("button", { name: "Remove from roster", exact: true }).click();
  expect((await confirmConflict).status()).toBe(409);
  await expect(confirmDialog).toBeVisible();
  await expect.poll(async () => {
    const text = await normalizedText(confirmDialog);
    return text !== initialConfirmText && text !== confirmServerErrorText;
  }).toBe(true);
  await expect(confirmDialog).not.toContainText("roster_entry_not_found");
  await expect.poll(() => connectionReads()).toBeGreaterThan(readsBeforeConfirmConflict);

  await confirmDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "priya.shah@northwind.example")).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toBeVisible();

  // 403 on a roster mutation goes through the session refusal path and withdraws the screen.
  replyMode = { kind: "error", status: 403, code: "role_not_allowed" };
  await openRowActions(rosterTable(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  await page.getByRole("alertdialog", { name: /Chloe Martin/ }).getByRole("button", { name: "Remove from roster", exact: true }).click();
  await expect(rosterRegion(page)).toHaveCount(0);
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(banners(page)).toHaveCount(1);
});

test("transitions the screen to unavailable instead of wedging on loading when a roster write returns 404", async ({ page }) => {
  await openEntra(page, makeConnection(), (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );

  const notFoundResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await openRowActions(rosterTable(page), "Priya Shah");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  await page.getByRole("alertdialog", { name: /Priya Shah/ }).getByRole("button", { name: "Remove from roster", exact: true }).click();
  expect((await notFoundResponse).status()).toBe(404);

  await expect(rosterRegion(page)).toHaveCount(0);
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(banners(page)).toHaveCount(1);
});

test("withdraws the screen through the session-expiry flow without wedging when a roster write returns 401", async ({ page }) => {
  await openEntra(page, makeConnection(), (route) =>
    route.fulfill({ status: 401, json: { error: "unauthorized" } }),
  );

  const unauthorizedResponse = page.waitForResponse((response) => rosterRoute.test(new URL(response.url()).pathname));
  await openRowActions(differencesRegion(page), "Chloe Martin");
  await page.getByRole("menuitem", { name: "Add to roster", exact: true }).click();
  expect((await unauthorizedResponse).status()).toBe(401);

  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(rosterRegion(page)).toHaveCount(0);
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
});

test("keeps newly confirmed roster state when an older in-flight connection GET settles after the roster POST", async ({ page }) => {
  const staleConnection = makeConnection();
  await openEntra(page, staleConnection);
  await expect(rosterRegion(page)).toContainText("1 checked");

  const pendingGet: { route: Route | null; request: Request | null; settled: boolean } = {
    route: null,
    request: null,
    settled: false,
  };
  let markGetStarted!: () => void;
  const getStarted = new Promise<void>((resolve) => {
    markGetStarted = resolve;
  });
  let markGetSettled!: () => void;
  const getSettled = new Promise<void>((resolve) => {
    markGetSettled = resolve;
  });
  const onDone = (req: Request) => {
    if (req === pendingGet.request) {
      pendingGet.settled = true;
      markGetSettled();
    }
  };
  page.on("requestfinished", onDone);
  page.on("requestfailed", onDone);

  await page.route(connectionRoute, (route) => {
    if (pendingGet.request !== null) return route.fallback();
    pendingGet.route = route;
    pendingGet.request = route.request();
    markGetStarted();
    return undefined;
  });

  try {
    // Trigger a pre-mutation GET refetch and hold it in flight.
    await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
    await getStarted;

    // Confirm Chloe Martin while the older GET is still in flight.
    await openRowActions(differencesRegion(page), "Chloe Martin");
    await page.getByRole("menuitem", { name: "Add to roster", exact: true }).click();
    await expect(rowWith(rosterTable(page), "Chloe Martin")).toBeVisible();
    await expect(rosterRegion(page)).toContainText("2 checked");

    // Release the older pre-mutation GET with stale state if it was not already cancelled.
    const routeToFinish = pendingGet.route;
    pendingGet.route = null;
    if (routeToFinish && !pendingGet.settled) {
      await routeToFinish.fulfill({ json: staleConnection }).catch(() => undefined);
    }
    await getSettled;
    await page.evaluate(() => new Promise<void>((resolve) => {
      setTimeout(() => requestAnimationFrame(() => requestAnimationFrame(() => resolve())), 100);
    }));

    // Newly confirmed roster state must remain intact and never revert to the stale GET snapshot.
    await expect(rowWith(rosterTable(page), "Chloe Martin")).toBeVisible();
    await expect(rosterRegion(page)).toContainText("2 checked");
    await expect(rosterRegion(page)).not.toContainText("1 checked");
  } finally {
    page.off("requestfinished", onDone);
    page.off("requestfailed", onDone);
    const remaining = pendingGet.route;
    pendingGet.route = null;
    if (remaining && !pendingGet.settled) {
      await remaining.fulfill({ json: staleConnection }).catch(() => undefined);
    }
  }
});

test("supports roster menu actions, Add account picker, and single-avatar narrow rows without horizontal scroll", { tag: "@narrow" }, async ({ page }) => {
  const priyaByOmar = makeRosterEntry(PRIYA_ID, {
    displayName: "Priya Shah",
    userPrincipalName: "priya.shah@northwind.example",
    reason: "Primary global admin",
    decidedBy: omarActor,
  });
  const { posts } = await openEntra(
    page,
    makeConnection(
      { roster: [priyaByOmar] },
      {
        accounts: [priyaAccount, marcusAccount],
        otherHolders: [chloeHolder],
        differences: [{ userId: CHLOE_ID, kind: "unexpected" }],
      },
    ),
  );

  await expect(rosterRegion(page)).toBeVisible();
  await expect(differencesRegion(page)).toBeVisible();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  // At narrow (< 640 px) widths, Confirmed roster rows with a human actor keep at most 1 avatar (no competing second avatar).
  const priyaRow = rowWith(rosterTable(page), "Priya Shah");
  await expect(priyaRow).toContainText("Omar Patel");
  await expect(priyaRow).toContainText("Primary global admin");
  if (isNarrowScreen(page)) {
    await expect(priyaRow.locator(".oc-person")).toHaveCount(1);
  } else {
    await expect(priyaRow.locator(".oc-person")).toHaveCount(2);
  }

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
  const chloeRow = rowWith(rosterTable(page), "Chloe Martin");
  await expect(chloeRow).toContainText("1 May 2999");
  if (isNarrowScreen(page)) {
    await expect(chloeRow.locator(".oc-person")).toHaveCount(1);
  }

  // Add account works via RadioList at 360 px as well as desktop.
  await dismissToasts(page);
  await rosterRegion(page).getByRole("button", { name: "Add account", exact: true }).click();
  const addDrawer = page.getByRole("dialog");
  await expect(addDrawer).toBeVisible();
  await expect(addDrawer.getByLabel(/Object ID/i)).toHaveCount(0);
  await addDrawer.getByRole("radio", { name: /Marcus Lee/ }).check();
  await addDrawer.getByLabel(/Reason/).fill("Added via picker");
  await expectNoHorizontalOverflow(page);
  await submitButton(addDrawer).click();

  await expect(addDrawer).toBeHidden();
  expect(posts).toHaveLength(2);
  expect(posts[1]!.pathname).toBe(`/api/connectors/entra/roster/${MARCUS_ID}`);
  expect(posts[1]!.body).toEqual({ change: "expected", reason: "Added via picker" });
  const marcusRow = rowWith(rosterTable(page), "Marcus Lee");
  await expect(marcusRow).toBeVisible();
  if (isNarrowScreen(page)) {
    await expect(marcusRow.locator(".oc-person")).toHaveCount(1);
  }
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

async function expectRosterDecision(scope: Locator, decision: TimedRosterDecisionRecord) {
  await expect(scope).toContainText(timedRosterDecisionLabels[decision]);
  for (const [other, label] of Object.entries(timedRosterDecisionLabels)) {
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
