import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { REGISTER_PAGE_SIZE } from "../src/shared/limits";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";

const activityPath = /\/api\/workspace\/activity(?:\?|$)/;
const scopePath = /\/api\/program\/scope(?:\?|$)/;

const operator = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
} satisfies WorkspaceAccess;

const otherWorkspaceOperator = {
  workspaceId: "other-workspace",
  memberId: "other-operator",
  role: "operator",
} satisfies WorkspaceAccess;

const pureAdmin = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
} satisfies WorkspaceAccess;

const priya = person(operator.memberId, "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

type MockScopeStatus = "active" | "retiring" | "pending" | "retired";

type MockScopeEntry = {
  id: string;
  kind: "system" | "entity" | "environment";
  name: string;
  status: MockScopeStatus;
};

const defaultMockMembers = [
  {
    memberId: priya.id,
    displayName: priya.displayName,
    contactEmail: "priya@northwind.example",
    role: "operator",
    deactivatedAt: null,
    identityLinked: false,
    codeExpiresAt: null,
    lastSignedInAt: "2026-12-07T08:00:00Z",
    exampleRoster: false,
  },
  {
    memberId: omar.id,
    displayName: omar.displayName,
    contactEmail: "omar@northwind.example",
    role: "operator",
    deactivatedAt: null,
    identityLinked: false,
    codeExpiresAt: null,
    lastSignedInAt: "2026-12-07T07:00:00Z",
    exampleRoster: false,
  },
];

function activityEvent(
  id: string,
  kind: string,
  recordedAt: string,
  member: ReturnType<typeof person>,
  extra: Record<string, unknown> = {},
) {
  return {
    id,
    kind,
    memberId: member.id,
    member,
    actor: null,
    previousMember: null,
    reviewer: null,
    recordedAt,
    checkId: null,
    externalFindingId: null,
    auditEngagementId: null,
    auditItemId: null,
    controlId: null,
    controlRevision: null,
    ...extra,
  };
}

/**
 * Builds 33 scope entries (30 active/in-scope + 3 retired, strictly descending IDs 133..101):
 * - Page 1 (30 entries, IDs 133..104, nextBefore "104"):
 *   - 133: Payments API (active)
 *   - 132: Billing Core (active) — same-named active/retired pair
 *   - 131: Billing Core (retired) — same-named retired entry on page 1
 *   - 130: Legacy Invoicing (retired) — distinct retired entry on page 1
 *   - 129..104: 26 in-scope entries (retiring, pending, active)
 * - Page 2 (3 entries, IDs 103..101, nextBefore null):
 *   - 103: Core Ledger (active)
 *   - 102: Regional Warehouse (active)
 *   - 101: Legacy Payroll (retired) — older retired entry on page 2
 */
function buildScopeCatalog(): MockScopeEntry[] {
  const entries: MockScopeEntry[] = [
    { id: "133", kind: "system", name: "Payments API", status: "active" },
    { id: "132", kind: "system", name: "Billing Core", status: "active" },
    { id: "131", kind: "system", name: "Billing Core", status: "retired" },
    { id: "130", kind: "system", name: "Legacy Invoicing", status: "retired" },
    { id: "129", kind: "environment", name: "Platform service 01", status: "retiring" },
    { id: "128", kind: "entity", name: "Platform service 02", status: "pending" },
  ];
  for (let index = 3; index <= 26; index += 1) {
    const id = String(130 - index);
    entries.push({
      id,
      kind: "system",
      name: `Platform service ${String(index).padStart(2, "0")}`,
      status: "active",
    });
  }
  entries.push(
    { id: "103", kind: "system", name: "Core Ledger", status: "active" },
    { id: "102", kind: "environment", name: "Regional Warehouse", status: "active" },
    { id: "101", kind: "system", name: "Legacy Payroll", status: "retired" },
  );
  return entries;
}

const PAGE_ONE_CURSOR = "104";
const ACTIVE_BILLING_CORE_ID = "132";
const RETIRED_BILLING_CORE_ID = "131";
const LEGACY_PAYROLL_ID = "101";

function pageScopeEntries(
  catalog: readonly MockScopeEntry[],
  url: URL,
  access: WorkspaceAccess,
): { status: number; json: Record<string, unknown> } {
  const status = url.searchParams.get("status");
  if (status !== null && status !== "active" && status !== "retired" && status !== "all") {
    return { status: 400, json: { error: "invalid_request" } };
  }
  const before = url.searchParams.get("before");
  if (before !== null && !/^[1-9][0-9]{0,18}$/.test(before)) {
    return { status: 400, json: { error: "invalid_request" } };
  }
  const filtered = catalog
    .filter((entry) => {
      if (status === "all") return true;
      if (status === "retired") return entry.status === "retired";
      return entry.status !== "retired";
    })
    .sort((a, b) => (BigInt(b.id) > BigInt(a.id) ? 1 : BigInt(b.id) < BigInt(a.id) ? -1 : 0))
    .filter((entry) => before === null || BigInt(entry.id) < BigInt(before));
  const entries = filtered.slice(0, REGISTER_PAGE_SIZE);
  const nextBefore = filtered.length > REGISTER_PAGE_SIZE ? (entries.at(-1)?.id ?? null) : null;
  return { status: 200, json: { access, entries, nextBefore } };
}

async function mockSession(
  page: Page,
  options: {
    access?: WorkspaceAccess | (() => WorkspaceAccess | undefined);
    onSessionRequest?: () => void;
  } = {},
) {
  const resolveAccess = () =>
    typeof options.access === "function" ? options.access() : (options.access ?? operator);
  await page.route("**/api/session", (route) => {
    options.onSessionRequest?.();
    const current = resolveAccess();
    return current
      ? route.fulfill({ json: current })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/members*", (route) => {
    const current = resolveAccess() ?? operator;
    return route.fulfill({
      json: {
        access: current,
        signInMethod: "accessCode",
        nextAfter: null,
        members: defaultMockMembers,
      },
    });
  });
}

function activityTable(page: Page) {
  return page.getByRole("table", { name: "Activity events", exact: true });
}

function recordTypeCombobox(page: Page) {
  return page.getByRole("combobox", { name: /^Record type/ });
}

function recordCombobox(page: Page) {
  return page.getByRole("combobox", { name: /^Record(?! type)/ });
}

function retryButtonInMain(page: Page) {
  return page.getByRole("main").getByRole("button", { name: "Retry", exact: true });
}

function nextActivityPageButton(page: Page) {
  return page
    .getByRole("navigation", { name: "Activity pages", exact: true })
    .getByRole("button", { name: "Go to next page" });
}

const unrelatedControlEvent = activityEvent("800", "control_revised", "2026-12-07T10:15:00Z", priya, {
  controlId: "12",
  controlRevision: 3,
  controlTitle: "Quarterly access review",
});

const otherWorkspaceControlEvent = activityEvent("801", "control_revised", "2026-12-07T10:20:00Z", omar, {
  controlId: "18",
  controlRevision: 1,
  controlTitle: "Other workspace control review",
});

const unrelatedPolicyEvent = activityEvent("799", "policy_revision_published", "2026-12-07T09:00:00Z", omar, {
  policyId: "7",
  policyRevision: 1,
  policyTitle: "Access control policy",
});

const loadedPageScopeEvent = activityEvent("790", "scope_entry_first_day_corrected", "2026-12-07T08:30:00Z", priya, {
  scopeEntryId: "900",
  scopeEntryName: "Loaded Page Scope",
  previousInScopeFrom: "2026-06-01",
  inScopeFrom: "2026-01-01",
  scopeFirstDayReason: "Adjusted initial scope boundary for FY26.",
});

const legacyPayrollPageOneEvent = activityEvent("502", "scope_entry_first_day_corrected", "2026-11-15T10:30:00Z", priya, {
  scopeEntryId: LEGACY_PAYROLL_ID,
  scopeEntryName: "Legacy Payroll",
  previousInScopeFrom: "2024-06-01",
  inScopeFrom: "2024-01-01",
  scopeFirstDayReason: "Corrected payroll cutover date before decommissioning.",
});

const legacyPayrollPageTwoEvent = activityEvent("501", "scope_entry_first_day_corrected", "2026-10-02T09:15:00Z", omar, {
  scopeEntryId: LEGACY_PAYROLL_ID,
  scopeEntryName: "Legacy Payroll",
  previousInScopeFrom: "2024-07-01",
  inScopeFrom: "2024-06-01",
  scopeFirstDayReason: "Aligned initial FY24 payroll audit boundary.",
});

test("picks active and retired scope entries across scope pages and pages through a retired entry's activity", async ({ page }) => {
  const catalog = buildScopeCatalog();
  const scopeRequests: URL[] = [];
  const activityRequests: URL[] = [];

  await mockSession(page);
  await page.route(scopePath, (route) => {
    const url = new URL(route.request().url());
    scopeRequests.push(url);
    const result = pageScopeEntries(catalog, url, operator);
    return route.fulfill({ status: result.status, json: result.json });
  });
  await page.route(activityPath, (route) => {
    const url = new URL(route.request().url());
    activityRequests.push(url);
    const recordType = url.searchParams.get("recordType");
    const recordId = url.searchParams.get("recordId");
    const before = url.searchParams.get("before");

    if (recordType === "scope_entry" && recordId === LEGACY_PAYROLL_ID) {
      if (before === legacyPayrollPageOneEvent.id) {
        return route.fulfill({
          json: { access: operator, events: [legacyPayrollPageTwoEvent], nextBefore: null },
        });
      }
      return route.fulfill({
        json: {
          access: operator,
          events: [legacyPayrollPageOneEvent],
          nextBefore: legacyPayrollPageOneEvent.id,
        },
      });
    }
    if (recordType === "scope_entry" && recordId !== null) {
      return route.fulfill({ json: { access: operator, events: [], nextBefore: null } });
    }
    return route.fulfill({
      json: {
        access: operator,
        events: [unrelatedControlEvent, unrelatedPolicyEvent],
        nextBefore: null,
      },
    });
  });

  // Unfiltered Activity page 1 contains only unrelated events (no Legacy Payroll rows).
  await page.goto("/activity");
  const table = activityTable(page);
  await expect(table).toContainText("Quarterly access review");
  await expect(table).toContainText("Access control policy");
  await expect(table).not.toContainText("Legacy Payroll");

  // Selecting Record type = Scope entry loads all active and retired scope entries across pages.
  await recordTypeCombobox(page).click();
  await page.getByRole("option", { name: "Scope entry", exact: true }).click();
  await expect(page).toHaveURL(/recordType=scope_entry/);

  const recordPicker = recordCombobox(page);
  await expect(recordPicker).toBeVisible();
  await expect(recordPicker).not.toContainText(/loading/i);
  await recordPicker.click();

  // Page-2 retired entry, page-2 active entry, page-1 retired entry, and active entries are all selectable.
  const legacyPayrollOption = page.getByRole("option", { name: /^Legacy Payroll/ });
  await expect(legacyPayrollOption).toBeVisible();
  await expect(legacyPayrollOption).toContainText("Retired");
  await expect(page.getByRole("option")).toHaveCount(catalog.length);
  await expect(page.getByRole("option", { name: "Payments API", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Core Ledger", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Legacy Invoicing/ })).toContainText("Retired");

  // Same-named active and retired entries both appear distinctly, with active sorted before retired.
  const billingCoreOptions = page.getByRole("option", { name: /^Billing Core/ });
  await expect(billingCoreOptions).toHaveCount(2);
  await expect(billingCoreOptions.nth(0)).not.toContainText("Retired");
  await expect(billingCoreOptions.nth(1)).toContainText("Retired");

  // Verify the scope API requests used status=all and followed the page cursor.
  expect(
    scopeRequests.map((url) => ({
      status: url.searchParams.get("status"),
      before: url.searchParams.get("before"),
    })),
  ).toEqual([
    { status: "all", before: null },
    { status: "all", before: PAGE_ONE_CURSOR },
  ]);

  // Picking each half of the same-named pair selects its distinct recordId.
  await billingCoreOptions.nth(0).click();
  await expect(page).toHaveURL(new RegExp(`recordId=${ACTIVE_BILLING_CORE_ID}`));
  await recordPicker.click();
  await page.getByRole("option", { name: /^Billing Core/ }).nth(1).click();
  await expect(page).toHaveURL(new RegExp(`recordId=${RETIRED_BILLING_CORE_ID}`));

  // Pick the page-2 retired scope entry and verify page 1 of its activity renders.
  await recordPicker.click();
  await page.getByRole("option", { name: /^Legacy Payroll/ }).click();
  await expect(page).toHaveURL(/recordType=scope_entry/);
  await expect(page).toHaveURL(new RegExp(`recordId=${LEGACY_PAYROLL_ID}`));
  await expect(page).not.toHaveURL(/before=/);
  await expect(recordPicker).toContainText("Legacy Payroll");

  await expect(table).toContainText("Corrected payroll cutover date before decommissioning.");
  await expect(table.getByRole("link", { name: "Legacy Payroll", exact: true })).toHaveAttribute(
    "href",
    `/program-scope?entry=${LEGACY_PAYROLL_ID}`,
  );
  await expect(table).not.toContainText("Quarterly access review");
  await expect(table).not.toContainText("Access control policy");

  // Page forward to page 2 of Legacy Payroll's activity events.
  const nextButton = nextActivityPageButton(page);
  await expect(nextButton).toBeEnabled();
  await nextButton.click();
  await expect(page).toHaveURL(new RegExp(`recordId=${LEGACY_PAYROLL_ID}`));
  await expect(page).toHaveURL(new RegExp(`before=${legacyPayrollPageOneEvent.id}`));
  await expect(table).toContainText("Aligned initial FY24 payroll audit boundary.");
  await expect(table).not.toContainText("Corrected payroll cutover date before decommissioning.");
  await expect(nextButton).toBeDisabled();

  expect(
    activityRequests.some(
      (url) =>
        url.searchParams.get("recordType") === "scope_entry"
        && url.searchParams.get("recordId") === LEGACY_PAYROLL_ID
        && url.searchParams.get("before") === null,
    ),
  ).toBe(true);
  expect(
    activityRequests.some(
      (url) =>
        url.searchParams.get("recordType") === "scope_entry"
        && url.searchParams.get("recordId") === LEGACY_PAYROLL_ID
        && url.searchParams.get("before") === legacyPayrollPageOneEvent.id,
    ),
  ).toBe(true);

  // Reloading preserves the URL filter, selected retired entry, its activity, and its Retired distinction.
  await page.reload();
  await expect(page).toHaveURL(/recordType=scope_entry/);
  await expect(page).toHaveURL(new RegExp(`recordId=${LEGACY_PAYROLL_ID}`));
  await expect(page).toHaveURL(new RegExp(`before=${legacyPayrollPageOneEvent.id}`));
  await expect(table).toContainText("Aligned initial FY24 payroll audit boundary.");
  await expect(recordPicker).toContainText("Legacy Payroll");
  await expect.poll(() => scopeRequests.length).toBe(4);
  await recordPicker.click();
  await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toContainText("Retired");
});

test.describe("scope entry record filter failure, security, and capability handling", () => {
  test("hides the Record filter and skips /api/program/scope when the session lacks program management capability", async ({ page }) => {
    const scopeRequests: URL[] = [];
    const activityRequests: URL[] = [];

    await mockSession(page, { access: pureAdmin });
    await page.route(scopePath, (route) => {
      scopeRequests.push(new URL(route.request().url()));
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.route(activityPath, (route) => {
      activityRequests.push(new URL(route.request().url()));
      return route.fulfill({
        json: { access: pureAdmin, events: [unrelatedControlEvent], nextBefore: null },
      });
    });

    await page.goto("/activity");
    await expect(activityTable(page)).toContainText("Quarterly access review");

    await recordTypeCombobox(page).click();
    await page.getByRole("option", { name: "Scope entry", exact: true }).click();
    await expect(page).toHaveURL(/recordType=scope_entry/);
    await expect.poll(() =>
      activityRequests.some((url) => url.searchParams.get("recordType") === "scope_entry"),
    ).toBe(true);

    await expect(recordCombobox(page)).toHaveCount(0);
    await expect(retryButtonInMain(page)).toHaveCount(0);
    expect(scopeRequests).toEqual([]);
  });

  test("surfaces a retryable error when a later scope page returns 500 and recovers with all pages on Retry", async ({ page }) => {
    const catalog = buildScopeCatalog();
    const scopeRequests: URL[] = [];
    let failPageTwo = true;

    await mockSession(page);
    await page.route(scopePath, (route) => {
      const url = new URL(route.request().url());
      scopeRequests.push(url);
      if (url.searchParams.get("before") !== null && failPageTwo) {
        return route.fulfill({ status: 500, json: { error: "unavailable" } });
      }
      const result = pageScopeEntries(catalog, url, operator);
      return route.fulfill({ status: result.status, json: result.json });
    });
    await page.route(activityPath, (route) => route.fulfill({
      json: { access: operator, events: [loadedPageScopeEvent], nextBefore: null },
    }));

    await page.goto("/activity");
    await expect(activityTable(page)).toContainText("Loaded Page Scope");

    await recordTypeCombobox(page).click();
    await page.getByRole("option", { name: "Scope entry", exact: true }).click();

    const retry = retryButtonInMain(page);
    const recordPicker = recordCombobox(page);
    await expect(retry).toBeVisible();
    await expect(retry).toBeEnabled();
    await expect(recordPicker).toHaveAttribute("aria-invalid", "true");
    expect(scopeRequests).toHaveLength(2);

    // Incomplete page-1-only scope results must not be committed as loaded options.
    await recordPicker.click();
    await expect(page.getByRole("option", { name: "Loaded Page Scope", exact: true })).toBeVisible();
    await expect(page.getByRole("option", { name: "Payments API", exact: true })).toHaveCount(0);
    await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toHaveCount(0);
    await page.keyboard.press("Escape");

    // Clicking Retry reloads both scope pages and restores every active and retired entry.
    failPageTwo = false;
    await retry.click();
    await expect(retry).toHaveCount(0);
    await expect(recordPicker).not.toHaveAttribute("aria-invalid", "true");

    await recordPicker.click();
    await expect(page.getByRole("option", { name: "Payments API", exact: true })).toBeVisible();
    await expect(page.getByRole("option", { name: "Core Ledger", exact: true })).toBeVisible();
    await expect(page.getByRole("option", { name: /^Legacy Invoicing/ })).toContainText("Retired");
    await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toContainText("Retired");
    expect(scopeRequests).toHaveLength(4);
  });

  test("rejects scope pages that omit nextBefore instead of truncating the record filter", async ({ page }) => {
    const catalog = buildScopeCatalog();
    const scopeRequests: URL[] = [];
    let mode: "omit-page-1" | "omit-page-2" | "healthy" = "omit-page-1";

    await mockSession(page);
    await page.route(scopePath, (route) => {
      const url = new URL(route.request().url());
      scopeRequests.push(url);
      const result = pageScopeEntries(catalog, url, operator);
      const before = url.searchParams.get("before");

      if (mode === "omit-page-1" && before === null) {
        const { entries, access } = result.json;
        return route.fulfill({ json: { access, entries } });
      }
      if (mode === "omit-page-2" && before !== null) {
        const { entries, access } = result.json;
        return route.fulfill({ json: { access, entries } });
      }
      return route.fulfill({ status: result.status, json: result.json });
    });
    await page.route(activityPath, (route) => route.fulfill({
      json: { access: operator, events: [loadedPageScopeEvent], nextBefore: null },
    }));

    await page.goto("/activity");
    await expect(activityTable(page)).toContainText("Loaded Page Scope");

    await recordTypeCombobox(page).click();
    await page.getByRole("option", { name: "Scope entry", exact: true }).click();

    const retry = retryButtonInMain(page);
    const recordPicker = recordCombobox(page);

    // Omitting nextBefore on page 1 fails closed into the retryable error state rather than truncating.
    await expect(retry).toBeVisible();
    await expect(retry).toBeEnabled();
    await expect(recordPicker).toHaveAttribute("aria-invalid", "true");
    expect(scopeRequests).toHaveLength(1);
    await recordPicker.click();
    await expect(page.getByRole("option", { name: "Payments API", exact: true })).toHaveCount(0);
    await page.keyboard.press("Escape");

    // Omitting nextBefore on page 2 also fails closed into the retryable error state.
    mode = "omit-page-2";
    const missingPageTwoResponse = page.waitForResponse(
      (response) => scopePath.test(response.url()) && new URL(response.url()).searchParams.get("before") === PAGE_ONE_CURSOR,
    );
    await retry.click();
    await missingPageTwoResponse;
    await expect.poll(() => scopeRequests.length).toBe(3);
    await expect(retry).toBeVisible();
    await expect(retry).toBeEnabled();
    await expect(recordPicker).toHaveAttribute("aria-invalid", "true");
    await recordPicker.click();
    await expect(page.getByRole("option", { name: "Payments API", exact: true })).toHaveCount(0);
    await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toHaveCount(0);
    await page.keyboard.press("Escape");

    // Once nextBefore is present (null on the final page), Retry succeeds and loads all entries.
    mode = "healthy";
    await retry.click();
    await expect(retry).toHaveCount(0);
    await expect(recordPicker).not.toHaveAttribute("aria-invalid", "true");
    await recordPicker.click();
    await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toContainText("Retired");
    expect(scopeRequests).toHaveLength(5);
  });

  test("rejects looping or non-decreasing scope cursors without unbounded requests and recovers on Retry", async ({ page }) => {
    const catalog = buildScopeCatalog();
    const scopeRequests: URL[] = [];
    let mode: "loop-cursor" | "non-decreasing-id" | "healthy" = "loop-cursor";
    let pageTwoHitsInMode = 0;

    await mockSession(page);
    await page.route(scopePath, (route) => {
      const url = new URL(route.request().url());
      scopeRequests.push(url);
      const before = url.searchParams.get("before");
      const result = pageScopeEntries(catalog, url, operator);

      if (before !== null && mode !== "healthy") {
        pageTwoHitsInMode += 1;
        // Safety cap so a buggy infinite loop fails the bounded-request assertion immediately.
        if (pageTwoHitsInMode > 5) {
          return route.fulfill({ status: 500, json: { error: "loop_detected" } });
        }
        if (mode === "loop-cursor") {
          return route.fulfill({
            json: {
              access: operator,
              entries: result.json.entries,
              nextBefore: PAGE_ONE_CURSOR,
            },
          });
        }
        return route.fulfill({
          json: {
            access: operator,
            entries: [{ id: PAGE_ONE_CURSOR, kind: "system", name: "Looping Scope", status: "retired" }],
            nextBefore: PAGE_ONE_CURSOR,
          },
        });
      }
      return route.fulfill({ status: result.status, json: result.json });
    });
    await page.route(activityPath, (route) => route.fulfill({
      json: { access: operator, events: [loadedPageScopeEvent], nextBefore: null },
    }));

    await page.goto("/activity");
    await expect(activityTable(page)).toContainText("Loaded Page Scope");

    await recordTypeCombobox(page).click();
    await page.getByRole("option", { name: "Scope entry", exact: true }).click();

    const retry = retryButtonInMain(page);
    const recordPicker = recordCombobox(page);

    // Repeating page 1's cursor on page 2 stops after 2 requests and shows the retryable error state.
    await expect(retry).toBeVisible();
    await expect(retry).toBeEnabled();
    await expect(recordPicker).toHaveAttribute("aria-invalid", "true");
    expect(scopeRequests).toHaveLength(2);

    // A non-decreasing entry ID with matching nextBefore also fails cleanly in 2 requests.
    mode = "non-decreasing-id";
    pageTwoHitsInMode = 0;
    const nonDecreasingPageTwoResponse = page.waitForResponse(
      (response) => scopePath.test(response.url()) && new URL(response.url()).searchParams.get("before") === PAGE_ONE_CURSOR,
    );
    await retry.click();
    await nonDecreasingPageTwoResponse;
    await expect.poll(() => scopeRequests.length).toBe(4);
    await expect(retry).toBeVisible();
    await expect(retry).toBeEnabled();
    await expect(recordPicker).toHaveAttribute("aria-invalid", "true");
    await recordPicker.click();
    await expect(page.getByRole("option", { name: /Looping Scope/ })).toHaveCount(0);
    await page.keyboard.press("Escape");

    // Retry succeeds cleanly once the server returns valid strictly decreasing pages.
    mode = "healthy";
    await retry.click();
    await expect(retry).toHaveCount(0);
    await expect(recordPicker).not.toHaveAttribute("aria-invalid", "true");
    await recordPicker.click();
    await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toContainText("Retired");
    expect(scopeRequests).toHaveLength(6);
  });

  test("rejects foreign workspace scope pages, suppresses the generic retry banner, and rechecks the session", async ({ page }) => {
    const catalog = buildScopeCatalog();
    let sessionAccess: WorkspaceAccess = operator;
    let sessionRequests = 0;
    let mode: "foreign-page-2" | "verified-other" = "foreign-page-2";

    await mockSession(page, {
      access: () => sessionAccess,
      onSessionRequest: () => { sessionRequests += 1; },
    });
    await page.route(scopePath, (route) => {
      const url = new URL(route.request().url());
      const before = url.searchParams.get("before");

      if (mode === "foreign-page-2") {
        if (before === null) {
          const result = pageScopeEntries(catalog, url, operator);
          return route.fulfill({ status: result.status, json: result.json });
        }
        mode = "verified-other";
        sessionAccess = otherWorkspaceOperator;
        return route.fulfill({
          json: {
            access: otherWorkspaceOperator,
            entries: [{ id: LEGACY_PAYROLL_ID, kind: "system", name: "Foreign Secret Scope", status: "retired" }],
            nextBefore: null,
          },
        });
      }
      return route.fulfill({
        json: {
          access: otherWorkspaceOperator,
          entries: [{ id: "50", kind: "system", name: "Verified Other Workspace Scope", status: "retired" }],
          nextBefore: null,
        },
      });
    });
    await page.route(activityPath, (route) => route.fulfill({
      json: {
        access: mode === "foreign-page-2" ? operator : otherWorkspaceOperator,
        events: [mode === "foreign-page-2" ? unrelatedControlEvent : otherWorkspaceControlEvent],
        nextBefore: null,
      },
    }));

    await page.goto("/activity");
    await expect(activityTable(page)).toContainText("Quarterly access review");
    const sessionsBeforeMismatch = sessionRequests;

    await recordTypeCombobox(page).click();
    await page.getByRole("option", { name: "Scope entry", exact: true }).click();

    await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBeforeMismatch);
    await expect(activityTable(page)).toContainText("Other workspace control review");
    await expect(retryButtonInMain(page)).toHaveCount(0);

    const recordPicker = recordCombobox(page);
    await expect(recordPicker).toBeVisible();
    await expect(recordPicker).not.toContainText(/loading/i);
    await expect(recordPicker).not.toHaveAttribute("aria-invalid", "true");
    await recordPicker.click();
    await expect(page.getByRole("option", { name: /^Verified Other Workspace Scope/ })).toContainText("Retired");
    await expect(page.getByRole("option", { name: /Foreign Secret Scope/ })).toHaveCount(0);
    await expect(page.getByRole("option", { name: "Payments API", exact: true })).toHaveCount(0);
  });

  test("reaches View unavailable and rechecks the session when a later scope page returns 403", async ({ page }) => {
    const catalog = buildScopeCatalog();
    const scopeRequests: URL[] = [];
    let sessionRequests = 0;

    await mockSession(page, {
      onSessionRequest: () => { sessionRequests += 1; },
    });
    await page.route(scopePath, (route) => {
      const url = new URL(route.request().url());
      scopeRequests.push(url);
      if (url.searchParams.get("before") !== null) {
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      }
      const result = pageScopeEntries(catalog, url, operator);
      return route.fulfill({ status: result.status, json: result.json });
    });
    await page.route(activityPath, (route) => route.fulfill({
      json: { access: operator, events: [unrelatedControlEvent], nextBefore: null },
    }));

    await page.goto("/activity");
    await expect(activityTable(page)).toContainText("Quarterly access review");
    const sessionsBefore403 = sessionRequests;

    await recordTypeCombobox(page).click();
    await page.getByRole("option", { name: "Scope entry", exact: true }).click();

    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBefore403);
    await expect(retryButtonInMain(page)).toHaveCount(0);
    expect(scopeRequests).toHaveLength(2);
  });

  test("transitions to sign-in without a retry banner when a later scope page returns 401", async ({ page }) => {
    const catalog = buildScopeCatalog();
    const scopeRequests: URL[] = [];
    let sessionAccess: WorkspaceAccess | undefined = operator;

    await mockSession(page, { access: () => sessionAccess });
    await page.route(scopePath, (route) => {
      const url = new URL(route.request().url());
      scopeRequests.push(url);
      if (url.searchParams.get("before") !== null) {
        sessionAccess = undefined;
        return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
      }
      const result = pageScopeEntries(catalog, url, operator);
      return route.fulfill({ status: result.status, json: result.json });
    });
    await page.route(activityPath, (route) => route.fulfill({
      json: { access: operator, events: [unrelatedControlEvent], nextBefore: null },
    }));

    await page.goto("/activity");
    await expect(activityTable(page)).toContainText("Quarterly access review");

    await recordTypeCombobox(page).click();
    await page.getByRole("option", { name: "Scope entry", exact: true }).click();

    await expect(page.getByRole("heading", { name: "Sign in to view activity" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
    expect(scopeRequests).toHaveLength(2);
  });
});

test(
  "expands Filters on narrow viewports to pick an off-page retired scope entry and view its activity without overflow",
  { tag: "@narrow" },
  async ({ page }) => {
    const catalog = buildScopeCatalog();

    await mockSession(page);
    await page.route(scopePath, (route) => {
      const url = new URL(route.request().url());
      const result = pageScopeEntries(catalog, url, operator);
      return route.fulfill({ status: result.status, json: result.json });
    });
    await page.route(activityPath, (route) => {
      const url = new URL(route.request().url());
      if (
        url.searchParams.get("recordType") === "scope_entry"
        && url.searchParams.get("recordId") === LEGACY_PAYROLL_ID
      ) {
        return route.fulfill({
          json: { access: operator, events: [legacyPayrollPageOneEvent], nextBefore: null },
        });
      }
      return route.fulfill({
        json: { access: operator, events: [unrelatedControlEvent], nextBefore: null },
      });
    });

    await page.goto("/activity");
    const table = activityTable(page);
    await expect(table).toContainText("Quarterly access review");

    const narrow = (page.viewportSize()?.width ?? 1440) < 640;
    if (narrow) {
      await expect(recordTypeCombobox(page)).not.toBeVisible();
      await page.getByRole("button", { name: /^Filters/ }).click();
    }

    await expect(recordTypeCombobox(page)).toBeVisible();
    await recordTypeCombobox(page).click();
    await page.getByRole("option", { name: "Scope entry", exact: true }).click();
    await expect(page).toHaveURL(/recordType=scope_entry/);

    const recordPicker = recordCombobox(page);
    await expect(recordPicker).toBeVisible();
    await expect(recordPicker).not.toContainText(/loading/i);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);

    await recordPicker.click();
    const legacyPayrollOption = page.getByRole("option", { name: /^Legacy Payroll/ });
    await expect(legacyPayrollOption).toBeVisible();
    await expect(legacyPayrollOption).toContainText("Retired");
    await legacyPayrollOption.click();

    await expect(page).toHaveURL(/recordType=scope_entry/);
    await expect(page).toHaveURL(new RegExp(`recordId=${LEGACY_PAYROLL_ID}`));
    await expect(recordPicker).toContainText("Legacy Payroll");
    await expect(table).toContainText("Corrected payroll cutover date before decommissioning.");
    await expect(table.getByRole("link", { name: "Legacy Payroll", exact: true })).toHaveAttribute(
      "href",
      `/program-scope?entry=${LEGACY_PAYROLL_ID}`,
    );
    await expect(table).not.toContainText("Quarterly access review");

    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
    const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  },
);
