import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  activityEvent,
  activityPath,
  activityRecordPage,
  activityRecordsPath,
  mockActivityRecords,
  mockSession,
  omar,
  operator,
  priya,
  type MockActivityRecord,
} from "./support/activityMocks";
import { closeOverflowFilters, revealFilterCombobox } from "./support/filterBar";
import { chosenPerson as chosenValue } from "./support/personPicker";

const ACTIVE_BILLING_CORE_ID = "902";
const RETIRED_BILLING_CORE_ID = "901";
const LEGACY_PAYROLL_ID = "1";

/** More scope entries than one answer offers; the retired Legacy Payroll is the last of them. */
const scopeEntries: MockActivityRecord[] = [
  { id: ACTIVE_BILLING_CORE_ID, title: "Billing Core", recordedAt: "2026-02-01T09:00:00Z" },
  { id: RETIRED_BILLING_CORE_ID, title: "Billing Core", recordedAt: "2025-02-01T09:00:00Z", state: "retired" },
  ...Array.from({ length: 60 }, (_, index) => ({
    id: String(800 - index),
    title: `Platform service ${String(index + 1).padStart(2, "0")}`,
    recordedAt: "2026-01-05T09:00:00Z",
  })),
  { id: LEGACY_PAYROLL_ID, title: "Legacy Payroll", recordedAt: "2024-01-05T09:00:00Z", state: "retired" },
];

const controlEvent = activityEvent("800", "control_revised", "2026-12-07T10:15:00Z", priya, {
  controlId: "12",
  controlRevision: 3,
  controlTitle: "Quarterly access review",
});

function payrollEvent(id: string, reason: string) {
  return activityEvent(id, "scope_entry_first_day_corrected", "2026-11-15T10:30:00Z", omar, {
    scopeEntryId: LEGACY_PAYROLL_ID,
    scopeEntryName: "Legacy Payroll",
    previousInScopeFrom: "2024-06-01",
    inScopeFrom: "2024-01-01",
    scopeFirstDayReason: reason,
  });
}

const activityTable = (page: Page) => page.getByRole("table", { name: "Activity events", exact: true });
const recordField = (page: Page) => page.getByRole("combobox", { name: /^Record(?! type)/ });
const retryButton = (page: Page) => page.getByRole("main").getByRole("button", { name: "Retry", exact: true });

async function mockActivity(page: Page) {
  await page.route(activityPath, (route) => route.fulfill({
    json: { access: operator, events: [controlEvent], nextBefore: null },
  }));
}

/** Opens the filters a narrow screen keeps collapsed, or collapses them again. */
async function toggleNarrowFilters(page: Page) {
  if (page.viewportSize()!.width < 640) await page.getByRole("button", { name: /^Filters/ }).click();
}

/**
 * Below 640 px the open filters cover the page's Retry, and their own Filters button too, so a click on the page title
 * closes them. Retry is clicked with them closed, where it withdraws the notice, and opening them and the Record field
 * reads the list again.
 */
async function retryWithNarrowFiltersClosed(page: Page) {
  await page.getByRole("heading", { level: 1 }).click();
  await expect(recordField(page)).toHaveCount(0);
  await retryButton(page).click();
  await expect(retryButton(page)).toHaveCount(0);
  await toggleNarrowFilters(page);
  await recordField(page).click();
}

/** At 640 px and wider, Record type and Record sit in the toolbar's Filters menu, which closes on a click outside it. */
const inFiltersMenu = (page: Page) => page.viewportSize()!.width >= 640;
const filtersMenuButton = (page: Page) => page.getByRole("search").getByRole("button", { name: /^Filters/ }).first();

async function chooseRecordType(page: Page, name: string) {
  await (await revealFilterCombobox(page, /^Record type/)).click();
  await page.getByRole("option", { name, exact: true }).click();
  if (!inFiltersMenu(page)) await expect(recordField(page)).toBeVisible();
}

/**
 * Shows the Record field, opening the Filters menu where it sits there. The menu closes when the field is first added
 * to it, and that can still be under way here, so the menu is opened only once it is closed.
 */
async function showRecordField(page: Page) {
  const field = recordField(page);
  if (inFiltersMenu(page)) {
    await expect(async () => {
      if (!(await field.isVisible()) && (await filtersMenuButton(page).getAttribute("aria-expanded")) !== "true") {
        await filtersMenuButton(page).click();
      }
      await expect(field).toBeVisible({ timeout: 1_000 });
    }).toPass();
  }
  await expect(field).toBeVisible();
}

/**
 * Opens the Record field's list. The Filters menu moves focus to its first field when it opens; when that is the Record
 * field, the focus alone reads the list, and a read that ends the session can take the field away before a click.
 */
async function openRecordList(page: Page) {
  if (!inFiltersMenu(page)) return recordField(page).click();
  await showRecordField(page);
  const field = recordField(page);
  const focused = await field.evaluate((element) => element === element.ownerDocument.activeElement).catch(() => true);
  if (!focused) await field.click();
}

test("finds a retired record beyond the first answer by search and pages through its activity", async ({ page }) => {
  await mockSession(page);
  const reads = await mockActivityRecords(page, { scope_entry: scopeEntries });
  await page.route(activityPath, (route) => {
    const url = new URL(route.request().url());
    const isPayroll = url.searchParams.get("recordType") === "scope_entry"
      && url.searchParams.get("recordId") === LEGACY_PAYROLL_ID;
    if (!isPayroll) return route.fulfill({ json: { access: operator, events: [controlEvent], nextBefore: null } });
    return route.fulfill({
      json: url.searchParams.get("before") === "502"
        ? { access: operator, events: [payrollEvent("501", "Aligned the first audit period.")], nextBefore: null }
        : { access: operator, events: [payrollEvent("502", "Corrected the cutover date.")], nextBefore: "502" },
    });
  });

  await page.goto("/activity");
  await expect(activityTable(page)).toContainText("Quarterly access review");
  await chooseRecordType(page, "Scope entry");
  // Nothing is read until the filter is opened.
  expect(reads).toEqual([]);

  // The first answer is bounded, says that it left records out, and tells records that share a title apart.
  await openRecordList(page);
  const billing = page.getByRole("option", { name: /^Billing Core/ });
  await expect(billing).toHaveCount(2);
  await expect(billing.nth(0)).not.toContainText("Retired");
  await expect(billing.nth(1)).toContainText("Retired");
  await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toHaveCount(0);
  await expect(page.getByText(/^There are more scope entries/)).toBeVisible();

  // A search reaches the record the first answer left out.
  await recordField(page).fill("payroll legacy");
  const payroll = page.getByRole("option", { name: /^Legacy Payroll/ });
  await expect(payroll).toContainText("Retired");
  await expect(page.getByRole("option")).toHaveCount(1);
  await expect(page.getByText(/^There are more scope entries/)).toHaveCount(0);
  await payroll.click();
  await expect(page).toHaveURL(new RegExp(`recordType=scope_entry&recordId=${LEGACY_PAYROLL_ID}(?:&|$)`));
  await expect(chosenValue(page, "Record")).toContainText("Legacy Payroll");
  await expect(activityTable(page)).toContainText("Corrected the cutover date.");

  await page.getByRole("navigation", { name: "Activity pages", exact: true })
    .getByRole("button", { name: "Go to next page" }).click();
  await expect(activityTable(page)).toContainText("Aligned the first audit period.");
  expect(reads.map((url) => url.searchParams.get("search"))).toEqual([null, "payroll legacy"]);

  // A shared link names its record from the server, with one read of that record alone.
  await page.reload();
  await showRecordField(page);
  await expect(chosenValue(page, "Record")).toContainText("Legacy Payroll");
  expect(reads.slice(2).map((url) => url.searchParams.get("recordId"))).toEqual([LEGACY_PAYROLL_ID]);

  // Clearing the record keeps the record type.
  await page.getByRole("button", { name: "Clear selection", exact: true }).click();
  await expect(page).not.toHaveURL(/recordId=/);
  await expect(page).toHaveURL(/recordType=scope_entry/);

  // The retired half of the same-named pair filters by its own record, not by its namesake.
  await recordField(page).click();
  await page.getByRole("option", { name: /^Billing Core/ }).nth(1).click();
  await expect(page).toHaveURL(new RegExp(`recordType=scope_entry&recordId=${RETIRED_BILLING_CORE_ID}(?:&|$)`));
});

test("offers incident exercises and the workspace's own system actor", async ({ page }) => {
  await mockSession(page);
  await mockActivityRecords(page, {
    incident: [{ id: "31", title: "Ransomware tabletop", detail: "INC-0031", state: "exercise" }],
    member: [{ id: "lena-former", title: "Lena Fischer", detail: "lena@northwind.example", state: "removed" }],
  });
  await mockActivity(page);

  await page.goto("/activity");
  await expect(activityTable(page)).toBeVisible();
  await chooseRecordType(page, "Incident");
  await openRecordList(page);
  const exercise = page.getByRole("option", { name: /^Ransomware tabletop/ });
  await expect(exercise).toContainText("Exercise");
  await exercise.click();
  await expect(page).toHaveURL(/recordType=incident&recordId=31(?:&|$)/);

  await chooseRecordType(page, "Member & sign-in");
  await openRecordList(page);
  await expect(page.getByRole("option", { name: /^Lena Fischer/ })).toContainText("Removed");
  await page.getByRole("option", { name: "System", exact: true }).click();
  await expect(page).toHaveURL(/recordType=member&recordId=system(?:&|$)/);
  await expect(chosenValue(page, "Record")).toContainText("System");
});

test("reports a failed or malformed record list once and reads it again on Retry", { tag: "@narrow" }, async ({ page }) => {
  test.skip(inFiltersMenu(page), "At 640 px and wider the field sits in the Filters menu, which Retry closes; the next test covers it.");
  await mockSession(page);
  let mode: "fail" | "malformed" | "answer" = "fail";
  let reads = 0;
  await page.route(activityRecordsPath, (route) => {
    reads += 1;
    if (mode === "fail") return route.fulfill({ status: 500, json: { error: "unavailable" } });
    const url = new URL(route.request().url());
    const answer = activityRecordPage(operator, scopeEntries, url);
    if (mode === "malformed") {
      return route.fulfill({ json: { ...answer, records: [{ ...answer.records[0], state: "archived" }] } });
    }
    return route.fulfill({ json: answer });
  });
  await mockActivity(page);

  await page.goto("/activity");
  await expect(activityTable(page)).toBeVisible();
  await toggleNarrowFilters(page);
  await chooseRecordType(page, "Scope entry");
  await recordField(page).click();
  await expect(retryButton(page)).toBeVisible();
  await expect(recordField(page)).toHaveAttribute("aria-invalid", "true");
  await expect(page.getByRole("option")).toHaveCount(0);
  await expect(activityTable(page)).toContainText("Quarterly access review");

  mode = "malformed";
  const malformed = page.waitForResponse(activityRecordsPath);
  await retryWithNarrowFiltersClosed(page);
  await malformed;
  await expect(recordField(page)).toHaveAttribute("aria-invalid", "true");
  await expect(page.getByRole("option")).toHaveCount(0);

  mode = "answer";
  await retryWithNarrowFiltersClosed(page);
  await expect(page.getByRole("option", { name: /^Billing Core/ })).toHaveCount(2);
  // The first read and one for each Retry.
  expect(reads).toBe(3);
  await expect(retryButton(page)).toHaveCount(0);
  await expect(recordField(page)).not.toHaveAttribute("aria-invalid", "true");

  // A failed search keeps the typed text, and the next read searches for it again.
  mode = "fail";
  await recordField(page).fill("legacy");
  await expect(retryButton(page)).toBeVisible();
  mode = "answer";
  await retryWithNarrowFiltersClosed(page);
  await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toBeVisible();
  await expect(recordField(page)).toHaveValue("legacy");
  expect(reads).toBe(5);
});

test("in the Filters menu, a failed record list marks the field and is read again when the menu opens", { tag: "@webkit" }, async ({ page }) => {
  test.skip(!inFiltersMenu(page), "Below 640 px the field sits in the narrow filters' popover; the test above covers it.");
  await mockSession(page);
  let fails = true;
  let reads = 0;
  await page.route(activityRecordsPath, (route) => {
    reads += 1;
    return fails
      ? route.fulfill({ status: 500, json: { error: "unavailable" } })
      : route.fulfill({ json: activityRecordPage(operator, scopeEntries, new URL(route.request().url())) });
  });
  await mockActivity(page);

  await page.goto("/activity");
  await expect(activityTable(page)).toBeVisible();
  await chooseRecordType(page, "Scope entry");
  await openRecordList(page);
  await expect(recordField(page)).toHaveAttribute("aria-invalid", "true");
  await expect(retryButton(page)).toHaveCount(1);
  await expect(page.getByRole("option")).toHaveCount(0);
  const failedReads = reads;

  // Retry sits outside the menu: with the menu closed it withdraws the notice, and opening the menu reads the list.
  await closeOverflowFilters(page);
  await expect(recordField(page)).toHaveCount(0);
  fails = false;
  await retryButton(page).click();
  await expect(retryButton(page)).toHaveCount(0);
  expect(reads).toBe(failedReads);
  await openRecordList(page);
  await expect(page.getByRole("option", { name: /^Billing Core/ })).toHaveCount(2);
  await expect(recordField(page)).not.toHaveAttribute("aria-invalid", "true");
  expect(reads).toBe(failedReads + 1);
});

test("keeps the filter and offers Retry when the selected record cannot be named", async ({ page }) => {
  await mockSession(page);
  let fails = true;
  await page.route(activityRecordsPath, (route) => (fails
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fulfill({ json: activityRecordPage(operator, scopeEntries, new URL(route.request().url())) })));
  await mockActivity(page);

  await page.goto(`/activity?recordType=scope_entry&recordId=${LEGACY_PAYROLL_ID}`);
  await expect(page.getByRole("main").getByText("Could not name the selected scope entry")).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`recordId=${LEGACY_PAYROLL_ID}(?:&|$)`));
  fails = false;
  await retryButton(page).click();
  await expect(retryButton(page)).toHaveCount(0);
  await showRecordField(page);
  await expect(chosenValue(page, "Record")).toContainText("Legacy Payroll");
});

test("Retry opens the search of a record that is already chosen, with one read per click", { tag: "@matrix" }, async ({ page }) => {
  test.fixme(true, "The Record field sits in a popover at every width (the Filters menu, and below 640 px the narrow filters since #845), which keeps Retry out of reach while the field is open. The FilterBar and Typeahead follow-up brings one-click Retry back.");
  await mockSession(page);
  let fails = false;
  const searches: Array<string | null> = [];
  await page.route(activityRecordsPath, (route) => {
    const url = new URL(route.request().url());
    if (!url.searchParams.has("recordId")) searches.push(url.searchParams.get("search"));
    return fails
      ? route.fulfill({ status: 500, json: { error: "unavailable" } })
      : route.fulfill({ json: activityRecordPage(operator, scopeEntries, url) });
  });
  await mockActivity(page);

  await page.goto(`/activity?recordType=scope_entry&recordId=${LEGACY_PAYROLL_ID}`);
  await toggleNarrowFilters(page);
  const chosen = chosenValue(page, "Record");
  await expect(chosen).toContainText("Legacy Payroll");

  // Leaving the field for Retry puts the chosen record's name back over the search box.
  fails = true;
  await chosen.click();
  await expect(retryButton(page)).toBeVisible();
  fails = false;
  await retryButton(page).click();
  await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toBeVisible();
  await expect(chosen).toHaveCount(0);
  await expect(recordField(page)).toBeFocused();
  await expect(recordField(page)).toHaveValue("Legacy Payroll");
  expect(searches).toEqual(["Legacy Payroll", "Legacy Payroll"]);

  // The same after another search failed: what is typed next is searched and can be chosen.
  fails = true;
  await page.keyboard.type("billing");
  await expect(retryButton(page)).toBeVisible();
  fails = false;
  await retryButton(page).click();
  await expect(page.getByRole("option", { name: /^Legacy Payroll/ })).toBeVisible();
  await expect(chosen).toHaveCount(0);
  await page.keyboard.type("billing");
  const billing = page.getByRole("option", { name: /^Billing Core/ });
  await expect(billing).toHaveCount(2);
  await billing.first().click();
  await expect(page).toHaveURL(new RegExp(`recordId=${ACTIVE_BILLING_CORE_ID}(?:&|$)`));
  expect(searches).toEqual(["Legacy Payroll", "Legacy Payroll", "billing", "Legacy Payroll", "billing"]);
});

test("drops a slower answer to an earlier search or record type", async ({ page }) => {
  await mockSession(page);
  const held: Array<() => Promise<void>> = [];
  await page.route(activityRecordsPath, (route) => {
    const url = new URL(route.request().url());
    const search = url.searchParams.get("search");
    if (search === "platform" || search === "billing") {
      const answer = search === "platform"
        ? { json: activityRecordPage(operator, scopeEntries, url) }
        : { status: 500, json: { error: "unavailable" } };
      // The page has given the request up by the time it is answered.
      held.push(() => route.fulfill(answer).catch(() => undefined));
      return undefined;
    }
    const records = url.searchParams.get("recordType") === "incident"
      ? [{ id: "31", title: "Ransomware tabletop" }]
      : scopeEntries;
    return route.fulfill({ json: activityRecordPage(operator, records, url) });
  });
  await mockActivity(page);

  await page.goto("/activity");
  await expect(activityTable(page)).toBeVisible();
  await chooseRecordType(page, "Scope entry");
  await openRecordList(page);
  // "platform" matches more records than one answer holds.
  await recordField(page).fill("platform");
  await expect.poll(() => held.length).toBe(1);
  await recordField(page).fill("payroll");
  const payroll = page.getByRole("option", { name: /^Legacy Payroll/ });
  await expect(payroll).toBeVisible();
  await held[0]!();
  // A search the page sends later shows that the late answer had its turn.
  await recordField(page).fill("legacy payroll");
  await expect(payroll).toBeVisible();
  await expect(page.getByRole("option")).toHaveCount(1);
  await expect(page.getByText(/^There are more scope entries/)).toHaveCount(0);

  await recordField(page).fill("billing");
  await expect.poll(() => held.length).toBe(2);
  await page.keyboard.press("Escape");
  await chooseRecordType(page, "Incident");
  await openRecordList(page);
  await expect(page.getByRole("option", { name: "Ransomware tabletop" })).toBeVisible();
  await held[1]!();
  await recordField(page).fill("ransomware");
  await expect(page.getByRole("option", { name: "Ransomware tabletop" })).toBeVisible();
  await expect(retryButton(page)).toHaveCount(0);
});

test("checks the session again, with no empty list, when the server no longer finds the records", async ({ page }) => {
  let sessionRequests = 0;
  await mockSession(page, { onSessionRequest: () => { sessionRequests += 1; } });
  let isFound = true;
  await page.route(activityRecordsPath, (route) => (isFound
    ? route.fulfill({ json: activityRecordPage(operator, scopeEntries, new URL(route.request().url())) })
    : route.fulfill({ status: 404, json: { error: "not_found" } })));
  await mockActivity(page);

  await page.goto("/activity");
  await expect(activityTable(page)).toBeVisible();
  await chooseRecordType(page, "Scope entry");
  await openRecordList(page);
  await expect(page.getByRole("option", { name: /^Billing Core/ })).toHaveCount(2);
  const sessionsBefore = sessionRequests;
  isFound = false;
  await recordField(page).fill("payroll");
  await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBefore);
  await expect(page.getByRole("option")).toHaveCount(0);
  await expect(page.getByText("No scope entry matches this search")).toHaveCount(0);
  await expect(retryButton(page)).toHaveCount(0);
});

test("asks for sign-in when the session ended before a record search", async ({ page }) => {
  let sessionAccess: WorkspaceAccess | undefined = operator;
  await mockSession(page, { access: () => sessionAccess });
  await page.route(activityRecordsPath, (route) => {
    sessionAccess = undefined;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await mockActivity(page);

  await page.goto("/activity");
  await expect(activityTable(page)).toBeVisible();
  await chooseRecordType(page, "Scope entry");
  await openRecordList(page);
  await expect(page.getByRole("heading", { name: "Sign in to view the activity log" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
});
