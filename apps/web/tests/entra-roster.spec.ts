import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { dismissToasts } from "./support/toast";

type Connection = components["schemas"]["EntraConnection"];
type Evidence = components["schemas"]["EntraEvidence"];
type Account = components["schemas"]["EntraAccount"];
type Holder = components["schemas"]["EntraRoleHolder"];
type RosterEntry = components["schemas"]["EntraRosterEntry"];

const connectionRoute = /\/api\/connectors\/entra$/;
const rosterRoute = /\/api\/connectors\/entra\/roster\/([^/?]+)$/;
const catalogRoute = /\/api\/test-catalog(?:\?|$)/;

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
const DEVON_ID = "33333333-cccc-4ccc-8ccc-000000000005";

const priyaActor = person("priya-shah", "Priya Shah");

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

const devonHolder: Holder = {
  objectId: DEVON_ID,
  displayName: "Devon Park",
  userPrincipalName: "devon.park@northwind.example",
  kind: "excluded",
  roles: [],
  exclusion: { objectId: DEVON_ID, reason: "Former administrator", expiresOn: "2999-01-31" },
};

const priyaRosterEntry = makeRosterEntry(PRIYA_ID, {
  displayName: "Priya Shah",
  userPrincipalName: "priya.shah@northwind.example",
});

const devonExcludedEntry = makeRosterEntry(DEVON_ID, {
  displayName: "Devon Park",
  userPrincipalName: "devon.park@northwind.example",
  decision: "excluded",
  reason: "Former administrator",
  expiresOn: "2999-01-31",
});

function makeConnection(roster: RosterEntry[], evidence: Evidence): Connection {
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
  };
}

type RecordedRosterPost = {
  method: string;
  pathname: string;
  body: Record<string, unknown>;
};

const rosterRegion = (page: Page) => page.getByRole("region", { name: "Administrator roster", exact: true });
const rosterTable = (page: Page) => page.getByRole("table", { name: "Administrator roster", exact: true });
const rowWith = (container: Locator, text: string) => container.getByRole("row").filter({ hasText: text });
const submitButton = (drawer: Locator) => drawer.locator('button[type="submit"]');

async function openRowActions(container: Locator, text: string) {
  const row = rowWith(container, text);
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: /^Roster actions for / }).click();
}

test("adds discovered member role holders via Add account picker and confirms ending exclusions and removing roster entries", async ({ page }) => {
  const evidence: Evidence = {
    capability: { satisfied: 1, total: 1 },
    enforcement: { satisfied: 1, total: 1 },
    securityDefaults: false,
    eligibleAssignments: "read",
    registrationDetails: "read",
    conditionalAccess: "read",
    accounts: [priyaAccount, marcusAccount, hannahAccount],
    otherHolders: [chloeHolder, guestHolder, spHolder, devonHolder],
    differences: [{ userId: CHLOE_ID, kind: "unexpected" }],
  };
  let current = makeConnection([priyaRosterEntry, devonExcludedEntry], evidence);
  const posts: RecordedRosterPost[] = [];

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(connectionRoute, (route) => route.fulfill({ json: current }));
  await page.route(catalogRoute, (route) => route.fulfill({ json: { access: operator, entries: [], unknown: [] } }));
  await page.route(rosterRoute, async (route) => {
    const url = new URL(route.request().url());
    const match = rosterRoute.exec(url.pathname);
    const objectId = decodeURIComponent(match?.[1] ?? "");
    const body = (route.request().postDataJSON() ?? {}) as Record<string, unknown>;
    posts.push({ method: route.request().method(), pathname: url.pathname, body });

    const change = body.change as "expected" | "excluded" | "removed";
    const reason = typeof body.reason === "string" && body.reason.trim() ? body.reason.trim() : null;
    const expiresOn = typeof body.expiresOn === "string" ? body.expiresOn : null;
    const knownAccount = [
      ...current.roster,
      ...(current.result?.evidence?.accounts ?? []),
      ...(current.result?.evidence?.otherHolders ?? []),
    ].find((item) => item.objectId === objectId);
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
    current = makeConnection(nextRoster, evidence);
    await route.fulfill({ json: current });
  });

  await page.goto("/entra");
  await expect(page.getByRole("heading", { name: "Microsoft Entra ID", level: 1 })).toBeVisible();

  // Add account picker offers only eligible member role holders (no raw Object ID input) and hides when empty.
  await rosterRegion(page).getByRole("button", { name: "Add account", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByLabel(/Object ID/i)).toHaveCount(0);
  const administratorGroup = drawer.getByRole("radiogroup", { name: /^Administrator/ });
  await expect(administratorGroup.getByRole("radio")).toHaveCount(2);
  await expect(administratorGroup).toContainText("Chloe Martin");
  await expect(administratorGroup).toContainText("Marcus Lee");
  for (const ineligible of ["Priya Shah", "Jordan Ellis", "Northwind Provisioning", "Hannah Brooks", "Devon Park"]) {
    await expect(administratorGroup).not.toContainText(ineligible);
  }
  await expect(submitButton(drawer)).toBeDisabled();

  await drawer.getByRole("radio", { name: /Chloe Martin/ }).check();
  await drawer.getByLabel(/Reason/).fill("Confirmed security administrator");
  await submitButton(drawer).click();
  await expect(drawer).toBeHidden();
  expect(posts[0]).toEqual({
    method: "POST",
    pathname: `/api/connectors/entra/roster/${CHLOE_ID}`,
    body: { change: "expected", reason: "Confirmed security administrator" },
  });
  await expect(rowWith(rosterTable(page), "Chloe Martin")).toBeVisible();

  await dismissToasts(page);
  await rosterRegion(page).getByRole("button", { name: "Add account", exact: true }).click();
  const secondDrawer = page.getByRole("dialog");
  await expect(secondDrawer.getByRole("radio")).toHaveCount(1);
  await secondDrawer.getByRole("radio", { name: /Marcus Lee/ }).check();
  await submitButton(secondDrawer).click();
  await expect(secondDrawer).toBeHidden();
  expect(posts[1]).toEqual({
    method: "POST",
    pathname: `/api/connectors/entra/roster/${MARCUS_ID}`,
    body: { change: "expected" },
  });
  await expect(rowWith(rosterTable(page), "Marcus Lee")).toBeVisible();
  await expect(rosterRegion(page).getByRole("button", { name: "Add account", exact: true })).toHaveCount(0);

  // Ending an exclusion requires confirmation: Cancel fires 0 POSTs, Confirm posts change: "removed".
  await dismissToasts(page);
  await openRowActions(rosterTable(page), "Devon Park");
  await page.getByRole("menuitem", { name: "End exclusion", exact: true }).click();
  const endDialog = page.getByRole("alertdialog", { name: /Devon Park/ });
  await expect(endDialog).toBeVisible();
  await endDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  expect(posts).toHaveLength(2);
  await expect(rowWith(rosterTable(page), "Devon Park")).toBeVisible();

  await openRowActions(rosterTable(page), "Devon Park");
  await page.getByRole("menuitem", { name: "End exclusion", exact: true }).click();
  await page.getByRole("alertdialog", { name: /Devon Park/ }).getByRole("button", { name: "End exclusion", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "Devon Park")).toHaveCount(0);
  expect(posts[2]).toEqual({
    method: "POST",
    pathname: `/api/connectors/entra/roster/${DEVON_ID}`,
    body: { change: "removed" },
  });

  // Removing a confirmed roster entry requires confirmation: Cancel fires 0 POSTs, Confirm posts change: "removed".
  await dismissToasts(page);
  await openRowActions(rosterTable(page), "priya.shah@northwind.example");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  const removeDialog = page.getByRole("alertdialog", { name: /Priya Shah/ });
  await expect(removeDialog).toBeVisible();
  await removeDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  expect(posts).toHaveLength(3);
  await expect(rowWith(rosterTable(page), "priya.shah@northwind.example")).toBeVisible();

  await openRowActions(rosterTable(page), "priya.shah@northwind.example");
  await page.getByRole("menuitem", { name: "Remove from roster", exact: true }).click();
  await page.getByRole("alertdialog", { name: /Priya Shah/ }).getByRole("button", { name: "Remove from roster", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(rowWith(rosterTable(page), "priya.shah@northwind.example")).toHaveCount(0);
  expect(posts[3]).toEqual({
    method: "POST",
    pathname: `/api/connectors/entra/roster/${PRIYA_ID}`,
    body: { change: "removed" },
  });
});
