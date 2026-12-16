import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  activityEvent,
  activityPath,
  defaultMockMembers,
  mockSession,
  omar,
  operator,
  priya,
} from "./support/activityMocks";
import { revealFilterButton, revealFilterCombobox, revealFilterField } from "./support/filterBar";
import { person } from "./support/people";

const exportPath = /\/api\/workspace\/activity\/export(?:\?|$)/;
const systemActor = person("system", "", false);

/** Opens the peek's "Filter the log" menu; its items render in a portal outside the peek dialog. */
async function openFilterMenu(peek: Locator) {
  await peek.getByRole("button", { name: "Filter the log", exact: true }).click();
}

async function chooseFilter(page: Page, peek: Locator, name: string) {
  await openFilterMenu(peek);
  await page.getByRole("menuitem", { name, exact: true }).click();
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
}

const ACTIVITY_CLOCK_SEED = new Date("2026-12-07T11:00:00Z");
const ACTIVITY_CLOCK_START = new Date("2026-12-07T12:00:00Z");

/**
 * Installs Playwright's virtual clock paused at a fixed instant before navigation, then loads
 * `/activity` while pumping small virtual ticks until the table mounts. Seeding an hour earlier
 * prevents IPC latency from triggering `Cannot fast-forward to the past`, and small ticks flush
 * zero-delay router/query timers while keeping virtual time far below `monitorSession`'s 15 s interval
 * regardless of wall-clock page load duration.
 */
async function gotoActivityWithPausedClock(page: Page, url: string) {
  await page.clock.install({ time: ACTIVITY_CLOCK_SEED });
  await page.clock.pauseAt(ACTIVITY_CLOCK_START);
  await page.goto(url);
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect
    .poll(async () => {
      if (await table.isVisible()) return true;
      await page.clock.runFor(20);
      return await table.isVisible();
    })
    .toBe(true);
  await page.clock.runFor(50);
  return table;
}

test("filters activity by read mode, actor, record type, custom rule slug, event type, dates, and URL cursor pagination", async ({ page }) => {
  let sessionRequests = 0;
  await mockSession(page, { onSessionRequest: () => { sessionRequests += 1; } });
  await page.route("**/api/controls*", (route) => route.fulfill({
    json: {
      access: operator,
      controls: [
        { id: "12", title: "Quarterly access review" },
        { id: "19", title: "Production change approval" },
      ],
      owners: [],
      nextBefore: null,
    },
  }));
  await page.route("**/api/custom-rules*", (route) => route.fulfill({
    json: {
      access: operator,
      rules: [
        { id: "backup.verified", title: "Backup restore verified" },
        { id: "42", title: "Numeric custom rule" },
      ],
    },
  }));

  const customRuleEvent = activityEvent("200", "custom_rule_created", "2026-12-07T11:00:00Z", priya, {
    customRuleId: "backup.verified",
    customRuleTitle: "Backup restore verified",
  });
  const control12Event = activityEvent("199", "control_revised", "2026-12-07T10:15:00Z", priya, {
    controlId: "12",
    controlRevision: 3,
    controlTitle: "Quarterly access review",
  });
  const policyEvent = activityEvent("198", "policy_revision_published", "2026-12-07T09:00:00Z", omar, {
    policyId: "7",
    policyRevision: 1,
    policyTitle: "Backup policy",
  });
  const olderEvent = activityEvent("197", "policy_revision_published", "2026-12-06T08:00:00Z", omar, {
    policyId: "8",
    policyRevision: 1,
    policyTitle: "Incident response policy",
  });
  const viewedEvent = activityEvent("196", "evidence_read", "2026-12-06T09:00:00Z", omar, {
    checkId: "chk-1",
    checkTitle: "PR approval check",
  });
  const throttleEvent = activityEvent("195", "sign_in_throttled", "2026-12-07T14:30:00Z", priya, {
    signInThrottle: { scope: "member", attempts: 5, windowSeconds: 900, source: "203.0.113.10" },
  });
  const docPublishedEvent = activityEvent("194", "trust_center_document_published", "2026-12-07T14:10:00Z", priya, {
    documentId: "14",
    documentVersion: 1,
    documentTitle: "SOC 2 Type II Summary",
  });
  const docWithdrawnEvent = activityEvent("193", "trust_center_document_withdrawn", "2026-12-07T14:05:00Z", priya, {
    documentId: "14",
    documentVersion: 1,
    documentTitle: "SOC 2 Type II Summary",
  });
  const oidcEvent = activityEvent("192", "oidc_policy_invalidated", "2026-12-05T14:20:00Z", systemActor);
  const trustCenterSettingsEvent = activityEvent("191", "trust_center_settings_updated", "2026-12-05T14:00:00Z", priya);
  const kindEvents = [
    throttleEvent,
    docPublishedEvent,
    docWithdrawnEvent,
    oidcEvent,
    trustCenterSettingsEvent,
  ];

  const seenUrls: URL[] = [];
  await page.route(activityPath, (route) => {
    const url = new URL(route.request().url());
    seenUrls.push(url);
    const before = url.searchParams.get("before");
    const kind = url.searchParams.get("kind");
    const reads = url.searchParams.get("reads");
    const recordType = url.searchParams.get("recordType");
    const recordId = url.searchParams.get("recordId");
    const actor = url.searchParams.get("actor");
    if (before === "198") {
      return route.fulfill({ json: { access: operator, events: [olderEvent], nextBefore: null } });
    }
    if (kind) {
      const wanted = new Set(kind.split(","));
      return route.fulfill({
        json: { access: operator, events: kindEvents.filter((event) => wanted.has(event.kind)), nextBefore: null },
      });
    }
    if (reads === "only") {
      return route.fulfill({ json: { access: operator, events: [viewedEvent], nextBefore: null } });
    }
    if (recordType === "control" && recordId === "12") {
      return route.fulfill({ json: { access: operator, events: [control12Event], nextBefore: null } });
    }
    if (recordType === "custom_rule" && recordId === "backup.verified") {
      return route.fulfill({ json: { access: operator, events: [customRuleEvent], nextBefore: null } });
    }
    if (actor === omar.id) {
      return route.fulfill({ json: { access: operator, events: [policyEvent], nextBefore: null } });
    }
    return route.fulfill({
      json: { access: operator, events: [customRuleEvent, control12Event, policyEvent], nextBefore: "198" },
    });
  });

  // Default view: Changes only (omits `reads` query param; hides viewed events).
  const table = await gotoActivityWithPausedClock(page, "/activity");
  await expect(table).toContainText("Backup restore verified");
  await expect(table).toContainText("Backup policy");
  await expect(page.getByText("Evidence viewed")).toHaveCount(0);
  expect(seenUrls[0]!.searchParams.get("reads")).toBeNull();
  await expect.poll(() => sessionRequests).toBeGreaterThanOrEqual(1);
  const sessionsAfterLoad = sessionRequests;

  // Cursor pagination puts `before` in the URL, loads page 2, and avoids re-fetching /api/session.
  const nextPageButton = page
    .getByRole("navigation", { name: "Activity pages", exact: true })
    .getByRole("button", { name: "Go to next page" });
  const pageTwoResponse = page.waitForResponse((response) =>
    activityPath.test(response.url()) && new URL(response.url()).searchParams.get("before") === "198",
  );
  await nextPageButton.click();
  await expect(page).toHaveURL(/before=198/);
  await pageTwoResponse;
  await expect.poll(() => seenUrls.some((url) => url.searchParams.get("before") === "198")).toBe(true);
  await page.clock.runFor(500);
  await expect(table).toContainText("Incident response policy");
  expect(sessionRequests).toBe(sessionsAfterLoad);

  // Opening and closing peek on page 2 keeps `before=198`, formats timestamp without raw ISO, and sends zero extra /api/session calls.
  await table.getByRole("link", { name: "Policy revision published" }).click();
  await expect(page).toHaveURL(/before=198/);
  await expect(page).toHaveURL(/peek=197/);
  const peek = page.getByRole("dialog", { name: "Policy revision published" });
  await expect(peek).toBeVisible();
  const recordedTime = peek.locator('time[datetime="2026-12-06T08:00:00Z"]').first();
  await expect(recordedTime).toBeVisible();
  await expect(recordedTime).toContainText("6 Dec 2026, 08:00 UTC");
  await expect(peek.getByText("2026-12-06T08:00:00Z")).not.toBeVisible();
  await expect(peek.getByRole("button", { name: "Filter the log", exact: true })).toBeVisible();
  await page.clock.runFor(500);
  expect(sessionRequests).toBe(sessionsAfterLoad);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/before=198/);
  await expect(page).not.toHaveURL(/peek=/);
  await page.clock.runFor(500);
  expect(sessionRequests).toBe(sessionsAfterLoad);
  await page.clock.resume();

  // Applying an Actor filter resets `before` in the URL and queries page 1.
  await (await revealFilterButton(page, /Actor|All actors/i)).click();
  await page.getByRole("option", { name: "Omar Haddad", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/actor=omar-haddad/);
  await expect(page).not.toHaveURL(/before=/);
  await expect.poll(() =>
    seenUrls.some((url) => url.searchParams.get("actor") === omar.id && url.searchParams.get("before") === null),
  ).toBe(true);

  // Selecting Record type = Custom rule opens the Record picker and accepts dotted rule slugs.
  await (await revealFilterCombobox(page, /^Record type/)).click();
  await page.getByRole("option", { name: "Custom rule", exact: true }).click();
  await expect(page).toHaveURL(/recordType=custom_rule/);
  const recordCombobox = await revealFilterCombobox(page, /^Record(?! type)/);
  await expect(recordCombobox).toBeVisible();
  await recordCombobox.click();
  await page.getByRole("option", { name: "Backup restore verified", exact: true }).click();
  await expect(page).toHaveURL(/recordId=backup\.verified/);
  await expect.poll(() =>
    seenUrls.some((url) =>
      url.searchParams.get("recordType") === "custom_rule"
      && url.searchParams.get("recordId") === "backup.verified"),
  ).toBe(true);

  // Interactive Event type MultiSelector selects an event kind and syncs `?kind=`.
  const eventTypeTrigger = await revealFilterButton(page, /Event type|All event types/i);
  await eventTypeTrigger.click();
  const eventSearch = page.getByPlaceholder("Search event types");
  await expect(eventSearch).toBeVisible();
  await eventSearch.fill("Sign-in attempts throttled");
  await page.getByRole("option", { name: "Sign-in attempts throttled", exact: true }).click();
  await expect(page).toHaveURL(/kind=sign_in_throttled/);
  await page.keyboard.press("Escape");
  await expect(table).toContainText("Sign-in attempts throttled");
  await expect(table).toContainText("5 failed attempts in 15 minutes");
  await expect(table).toContainText("203.0.113.10");
  await expect(table).not.toContainText("sign_in_throttled");

  // Date fields sync `from` and `to` to the URL and API requests.
  await (await revealFilterField(page, "From (UTC)")).fill("2026-12-01");
  await (await revealFilterField(page, "To (UTC)")).fill("2026-12-07");
  await expect(page).toHaveURL(/from=2026-12-01/);
  await expect(page).toHaveURL(/to=2026-12-07/);
  await expect.poll(() =>
    seenUrls.some((url) =>
      url.searchParams.get("from") === "2026-12-01" && url.searchParams.get("to") === "2026-12-07"),
  ).toBe(true);

  // Clear filters resets all filters and restores default rows.
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/activity$/);
  await expect(table).toContainText("Backup restore verified");
  await expect(table).toContainText("Backup policy");

  // Switching read mode to Viewed requests `reads=only`, updates URL, and links to check evidence.
  await page.getByRole("radio", { name: "Viewed", exact: true }).click();
  await expect(page).toHaveURL(/reads=only/);
  await expect(table).toContainText("Evidence viewed");
  await expect(table.getByRole("link", { name: "PR approval check" })).toHaveAttribute("href", "/evidence?check=chk-1");

  // URL-reproduced control filter sends control record params and links to the control record.
  await page.goto("/activity?recordType=control&recordId=12");
  await expect(table.getByRole("link", { name: "Quarterly access review, revision 3" })).toHaveAttribute(
    "href",
    "/controls/12",
  );
  await expect(table).not.toContainText("Backup policy");
  expect(seenUrls.some((url) => url.searchParams.get("recordType") === "control" && url.searchParams.get("recordId") === "12")).toBe(true);

  // Multi-kind URL filter sorts `?kind=` canonically, groups events across multiple UTC days,
  // and links Trust Center documents and settings.
  await page.goto(
    "/activity?kind=sign_in_throttled,trust_center_document_published,trust_center_document_withdrawn,oidc_policy_invalidated,trust_center_settings_updated",
  );
  await expect(page.getByRole("heading", { level: 2, name: "7 Dec 2026" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: "5 Dec 2026" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: "2026-12-07" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 2, name: "2026-12-05" })).toHaveCount(0);
  const dec7Table = page.getByRole("table", { name: "Activity events on 7 Dec 2026", exact: true });
  const dec5Table = page.getByRole("table", { name: "Activity events on 5 Dec 2026", exact: true });
  const dec7Rows = dec7Table.getByRole("row").filter({ has: page.getByRole("cell") });
  const dec5Rows = dec5Table.getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(dec7Rows).toHaveCount(3);
  await expect(dec5Rows).toHaveCount(2);
  await expect(dec7Table).not.toContainText("Recorded activity");
  await expect(dec7Table).not.toContainText("sign_in_throttled");
  await expect(dec7Table).not.toContainText("trust_center_document_published");
  await expect(dec5Table).not.toContainText("oidc_policy_invalidated");
  await expect(dec7Rows.nth(0)).toContainText("Sign-in attempts throttled");
  await expect(dec7Rows.nth(0)).toContainText("5 failed attempts in 15 minutes");
  await expect(dec7Rows.nth(0)).toContainText("203.0.113.10");
  await expect(dec7Rows.nth(1)).toContainText("Trust Center document published");
  await expect(dec7Rows.nth(1).getByRole("link", { name: "SOC 2 Type II Summary, version 1" })).toHaveAttribute(
    "href",
    "/evidence?section=documents&document=14",
  );
  await expect(dec7Rows.nth(2)).toContainText("Trust Center document withdrawn");
  await expect(dec7Rows.nth(2).getByRole("link", { name: "SOC 2 Type II Summary, version 1" })).toHaveAttribute(
    "href",
    "/evidence?section=documents&document=14",
  );
  await expect(dec5Rows.nth(0)).toContainText("Sign-in sessions ended by identity provider policy change");
  await expect(dec5Rows.nth(0)).toContainText("System");
  await expect(dec5Rows.nth(0)).not.toContainText("Name not set");
  await expect(dec5Rows.nth(0)).toContainText("Existing sign-in sessions and access codes ended");
  await expect(dec5Rows.nth(1)).toContainText("Trust Center settings updated");
  await expect(dec5Rows.nth(1).getByRole("link", { name: "Trust Center", exact: true })).toHaveAttribute(
    "href",
    "/trust-center",
  );
  expect(
    seenUrls.some(
      (url) =>
        url.searchParams.get("kind")
        === "oidc_policy_invalidated,sign_in_throttled,trust_center_document_published,trust_center_document_withdrawn,trust_center_settings_updated",
    ),
  ).toBe(true);
});

test("exports the currently filtered activity range as CSV or JSON and shows a digest receipt", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/controls*", (route) => route.fulfill({
    json: {
      access: operator,
      controls: [{ id: "12", title: "Access reviews" }],
      owners: [],
      nextBefore: null,
    },
  }));
  const event = activityEvent("91", "control_revised", "2026-12-07T11:00:00Z", priya, {
    controlId: "12",
    controlRevision: 2,
    controlTitle: "Access reviews",
  });
  await page.route(activityPath, (route) => route.fulfill({
    json: { access: operator, events: [event], nextBefore: null },
  }));

  const csvBody = "id,recorded_at,kind,action\n91,2026-12-07T11:00:00Z,control_revised,Control revised\n";
  const exportRequests: URL[] = [];
  let csvAttempt = 0;
  let jsonAttempt = 0;
  await page.route(exportPath, (route) => {
    const url = new URL(route.request().url());
    exportRequests.push(url);
    const fmt = url.searchParams.get("format");
    if (fmt === "json") {
      jsonAttempt += 1;
      if (jsonAttempt === 1) {
        return route.fulfill({ status: 422, json: { error: "export_too_large" } });
      }
      return route.fulfill({
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "content-disposition": 'attachment; filename="workspace-activity.json"',
          "x-content-digest": `sha256:${"a".repeat(64)}`,
        },
        body: JSON.stringify({ formatVersion: 1, eventCount: 1, events: [event] }),
      });
    }
    csvAttempt += 1;
    if (csvAttempt === 1) {
      return route.fulfill({ status: 422, json: { error: "export_too_large" } });
    }
    if (csvAttempt === 2) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    return route.fulfill({
      status: 200,
      headers: {
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": 'attachment; filename="workspace-activity.csv"',
        "x-content-digest": `sha256:${"b".repeat(64)}`,
      },
      body: csvBody,
    });
  });

  await page.goto("/activity?recordType=control&recordId=12&from=2026-12-01&to=2026-12-07");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Export activity" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("1 Dec 2026 to 7 Dec 2026 (UTC)");
  await expect(dialog).not.toContainText("2026-12-01");

  const cancelButton = dialog.getByRole("button", { name: "Cancel", exact: true });
  const doneButton = dialog.getByRole("button", { name: "Done", exact: true });
  const downloadCsvButton = dialog.getByRole("button", { name: "Download CSV", exact: true });
  await expect(cancelButton).toBeVisible();
  await expect(doneButton).toHaveCount(0);

  // 422 and 500 failures render an error alert with Retry and keep Cancel active instead of Done.
  await downloadCsvButton.click();
  const errorAlert = dialog.getByRole("alert");
  await expect(errorAlert).toBeVisible();
  const retryButton = dialog.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  await expect.poll(() => exportRequests.length).toBe(1);
  await expect(doneButton).toHaveCount(0);
  await expect(cancelButton).toBeVisible();
  await expect(downloadCsvButton).toBeEnabled();
  await expect(retryButton).toBeFocused();

  await page.keyboard.press("Enter");
  await expect.poll(() => exportRequests.length).toBe(2);
  await expect(errorAlert).toBeVisible();
  await expect(retryButton).toBeEnabled();
  await expect(retryButton).toBeFocused();
  await expect(doneButton).toHaveCount(0);
  await expect(cancelButton).toBeVisible();
  await expect(downloadCsvButton).toBeEnabled();

  // Retrying via keyboard once the endpoint succeeds triggers a real browser download, displays the receipt,
  // shows Done (removing Cancel), and moves focus onto Done rather than dropping to body.
  const csvDownloadPromise = page.waitForEvent("download");
  await page.keyboard.press("Enter");
  const csvDownload = await csvDownloadPromise;
  expect(csvDownload.suggestedFilename()).toBe("workspace-activity.csv");
  await expect(errorAlert).toHaveCount(0);
  const receiptRegion = dialog.getByRole("region", { name: "Export receipt" });
  await expect(receiptRegion).toBeVisible();
  await expect(receiptRegion).toContainText("workspace-activity.csv");
  await expect(receiptRegion).toContainText(`${csvBody.length} B`);
  await expect(receiptRegion.locator("time[datetime]")).toBeVisible();
  await expect(receiptRegion.getByRole("button", { name: "Copy SHA-256 fingerprint" })).toBeVisible();

  await expect(cancelButton).toHaveCount(0);
  await expect(downloadCsvButton).toBeVisible();
  await expect(downloadCsvButton).toBeEnabled();
  await expect(doneButton).toBeVisible();
  await expect(doneButton).toBeFocused();

  expect(exportRequests[2]!.searchParams.get("format")).toBe("csv");
  expect(exportRequests[2]!.searchParams.get("recordType")).toBe("control");
  expect(exportRequests[2]!.searchParams.get("recordId")).toBe("12");
  expect(exportRequests[2]!.searchParams.get("from")).toBe("2026-12-01");
  expect(exportRequests[2]!.searchParams.get("to")).toBe("2026-12-07");

  // Switching to JSON and hitting a failed subsequent download preserves the prior CSV receipt
  // and keeps focus inside the dialog.
  await dialog.getByRole("radio", { name: "JSON", exact: true }).click();
  const downloadJsonButton = dialog.getByRole("button", { name: "Download JSON", exact: true });
  await expect(doneButton).toBeVisible();
  await downloadJsonButton.focus();
  await page.keyboard.press("Enter");
  await expect.poll(() => exportRequests.length).toBe(4);
  await expect(errorAlert).toBeVisible();
  await expect(receiptRegion).toContainText("workspace-activity.csv");
  await expect(cancelButton).toHaveCount(0);
  await expect(retryButton).toBeFocused();
  await expect(downloadJsonButton).toBeEnabled();

  // Activating Download JSON from the keyboard succeeds, updates the receipt,
  // and focuses Done so pressing Enter dismisses the dialog.
  const jsonDownloadPromise = page.waitForEvent("download");
  await downloadJsonButton.focus();
  await page.keyboard.press("Enter");
  const jsonDownload = await jsonDownloadPromise;
  expect(jsonDownload.suggestedFilename()).toBe("workspace-activity.json");
  await expect(errorAlert).toHaveCount(0);
  await expect(receiptRegion).toContainText("workspace-activity.json");
  await expect(receiptRegion.getByRole("button", { name: "Copy SHA-256 fingerprint" })).toBeVisible();
  await expect(cancelButton).toHaveCount(0);
  await expect(doneButton).toBeFocused();
  expect(exportRequests[4]!.searchParams.get("format")).toBe("json");

  await page.keyboard.press("Enter");
  await expect(dialog).toHaveCount(0);
});

test("disables export on an empty scope and closes the export dialog on 401 or 403 responses", async ({ page }) => {
  let sessionRequests = 0;
  let sessionAccess: WorkspaceAccess | undefined = operator;
  await mockSession(page, {
    access: () => sessionAccess,
    onSessionRequest: () => { sessionRequests += 1; },
  });

  const sampleEvent = activityEvent("401", "control_revised", "2026-12-07T11:00:00Z", priya, {
    controlId: "12",
    controlRevision: 1,
    controlTitle: "Access reviews",
  });
  let currentEvents: unknown[] = [];
  let activityRequests = 0;
  await page.route(activityPath, (route) => {
    activityRequests += 1;
    return route.fulfill({
      json: { access: operator, events: currentEvents, nextBefore: null },
    });
  });

  let exportStatus = 200;
  await page.route(exportPath, (route) => {
    if (exportStatus === 200) {
      return route.fulfill({
        status: 200,
        headers: {
          "content-type": "text/csv; charset=utf-8",
          "content-disposition": 'attachment; filename="workspace-activity.csv"',
          "x-content-digest": `sha256:${"d".repeat(64)}`,
        },
        body: "id,recorded_at,kind,action\n401,2026-12-07T11:00:00Z,control_revised,Control revised\n",
      });
    }
    return route.fulfill({
      status: exportStatus,
      json: { error: exportStatus === 401 ? "sign_in_required" : "capability_required" },
    });
  });

  // Empty loaded scope disables the Export button.
  await page.goto("/activity");
  await expect(page.getByRole("heading", { name: "No activity yet" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Export", exact: true })).toBeDisabled();

  // If the scope becomes empty after a download succeeds, the post-download footer still renders
  // the disabledReason status line alongside the disabled Download CSV button while Done stays enabled.
  currentEvents = [sampleEvent];
  await page.goto("/activity");
  await expect(page.getByRole("table", { name: "Activity events", exact: true })).toContainText("Access reviews");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Export activity" });
  await expect(dialog).toBeVisible();
  const csvDownloadPromise = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Download CSV", exact: true }).click();
  await csvDownloadPromise;
  const doneButton = dialog.getByRole("button", { name: "Done", exact: true });
  const downloadCsvButton = dialog.getByRole("button", { name: "Download CSV", exact: true });
  const disabledStatus = dialog.locator("form").getByRole("status").filter({ hasText: /\S/ });
  await expect(doneButton).toBeVisible();
  await expect(downloadCsvButton).toBeEnabled();
  await expect(disabledStatus).toHaveCount(0);

  const requestsBeforeFocus = activityRequests;
  currentEvents = [];
  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
  });
  await expect.poll(() => activityRequests).toBeGreaterThan(requestsBeforeFocus);
  await expect(downloadCsvButton).toBeDisabled();
  await expect(doneButton).toBeEnabled();
  await expect(disabledStatus).toBeVisible();
  await expect(disabledStatus).toHaveText(/\S/);
  await doneButton.click();
  await expect(dialog).toHaveCount(0);

  // Export HTTP 403 closes the dialog and triggers session refusal/recheck.
  exportStatus = 403;
  currentEvents = [sampleEvent];
  await page.goto("/activity");
  await expect(page.getByRole("table", { name: "Activity events", exact: true })).toContainText("Access reviews");
  const sessionsBefore403 = sessionRequests;
  await page.getByRole("button", { name: "Export", exact: true }).click();
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Download CSV", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBefore403);

  // Export HTTP 401 closes the dialog and transitions to sign-in.
  exportStatus = 401;
  await page.goto("/activity");
  await expect(page.getByRole("table", { name: "Activity events", exact: true })).toContainText("Access reviews");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  await expect(dialog).toBeVisible();
  sessionAccess = undefined;
  await dialog.getByRole("button", { name: "Download CSV", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Sign in to view the activity log" })).toBeVisible();
});

test("keeps filter bar, search focus, and loaded rows during filter changes and HTTP 500 errors, and suppresses unavailable peek on 500", async ({ page }) => {
  await mockSession(page);

  const policyEvent = activityEvent("101", "policy_revision_published", "2026-12-07T10:00:00Z", priya, {
    policyId: "7",
    policyRevision: 1,
    policyTitle: "Backup policy",
  });
  const controlEvent = activityEvent("100", "control_revised", "2026-12-07T09:00:00Z", omar, {
    controlId: "12",
    controlRevision: 2,
    controlTitle: "Quarterly access review",
  });
  const viewedEvent = activityEvent("99", "evidence_read", "2026-12-07T08:00:00Z", omar, {
    checkId: "chk-1",
    checkTitle: "PR approval check",
  });

  const policyRequestStarted = deferred();
  const releasePolicyRequest = deferred();
  let failViewed = false;
  let failAll = false;
  let failAllRequests = false;

  await page.route(activityPath, async (route) => {
    if (failAllRequests) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    const url = new URL(route.request().url());
    const q = url.searchParams.get("q");
    const reads = url.searchParams.get("reads");

    if (reads === "only") {
      if (failViewed) return route.fulfill({ status: 500, json: { error: "unavailable" } });
      return route.fulfill({ json: { access: operator, events: [viewedEvent], nextBefore: null } });
    }
    if (reads === "include" && failAll) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    if (q === "policy") {
      policyRequestStarted.resolve();
      await releasePolicyRequest.promise;
      try {
        await route.fulfill({ json: { access: operator, events: [policyEvent], nextBefore: null } });
      } catch {
        // Test teardown or navigation may cancel the delayed request.
      }
      return;
    }
    return route.fulfill({ json: { access: operator, events: [policyEvent, controlEvent], nextBefore: null } });
  });

  await page.goto("/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect(table).toContainText("Backup policy");
  await expect(table).toContainText("Quarterly access review");

  const searchInput = page.getByRole("searchbox", { name: "Search activity" });
  await searchInput.focus();
  await expect(searchInput).toBeFocused();

  try {
    await searchInput.pressSequentially("policy");
    await expect(searchInput).toBeFocused();
    await expect(searchInput).toHaveValue("policy");

    await policyRequestStarted.promise;
    // While the request is in flight, search keeps focus and loaded rows stay visible.
    await expect(searchInput).toBeVisible();
    await expect(searchInput).toBeFocused();
    await expect(table).toContainText("Backup policy");
    await expect(table).toContainText("Quarterly access review");
  } finally {
    releasePolicyRequest.resolve();
  }

  // After the filtered response completes, only the matching row remains and search stays focused.
  await expect(table).toContainText("Backup policy");
  await expect(table).not.toContainText("Quarterly access review");
  await expect(searchInput).toBeVisible();
  await expect(searchInput).toBeFocused();

  // Trigger a filter change whose request fails with HTTP 500.
  failViewed = true;
  await page.getByRole("radio", { name: "Viewed", exact: true }).click();
  const alert = page.getByRole("main").getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
  const retryButton = page.getByRole("main").getByRole("button", { name: "Retry", exact: true });
  await expect(alert).toBeVisible();
  await expect(retryButton).toBeVisible();
  await expect(table).toContainText("Backup policy");
  await expect(searchInput).toBeVisible();
  const clearFilters = page.getByRole("button", { name: "Clear filters", exact: true });
  await expect(clearFilters).toBeVisible();

  // Retry recovers cleanly once the endpoint succeeds.
  failViewed = false;
  await retryButton.click();
  await expect(alert).toHaveCount(0);
  await expect(table).toContainText("Evidence viewed");

  // Clear filters also recovers directly from a filter error and loads the default page.
  failAll = true;
  await page.getByRole("radio", { name: "All", exact: true }).click();
  await expect(alert).toBeVisible();
  await expect(retryButton).toBeVisible();
  await expect(table).toContainText("Evidence viewed");
  await expect(searchInput).toBeVisible();
  await expect(clearFilters).toBeVisible();

  failAll = false;
  await clearFilters.click();
  await expect(alert).toHaveCount(0);
  await expect(page).toHaveURL(/\/settings\/activity$/);
  await expect(searchInput).toHaveValue("");
  await expect(table).toContainText("Backup policy");
  await expect(table).toContainText("Quarterly access review");

  // Initial HTTP 500 with ?peek= suppresses the unavailable peek dialog.
  failAllRequests = true;
  await page.goto("/activity?peek=50");
  const loadAlert = page
    .getByRole("main")
    .getByRole("alert")
    .filter({ has: page.getByRole("heading", { level: 2, name: "Could not load activity" }) });
  await expect(loadAlert).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("This event is not on this page")).toHaveCount(0);
});

test("preserves spaces, debounces search without re-fetching /api/session, and cancels pending search when opening peek", async ({ page }) => {
  let sessionRequests = 0;
  await mockSession(page, { onSessionRequest: () => { sessionRequests += 1; } });

  const accessReviewEvent = activityEvent("110", "control_revised", "2026-12-07T11:00:00Z", priya, {
    controlId: "12",
    controlRevision: 3,
    controlTitle: "Quarterly access review",
  });
  const backupPolicyEvent = activityEvent("109", "policy_revision_published", "2026-12-07T10:30:00Z", omar, {
    policyId: "7",
    policyRevision: 1,
    policyTitle: "Backup policy",
  });

  const activityQueries: URL[] = [];
  await page.route(activityPath, (route) => {
    const url = new URL(route.request().url());
    activityQueries.push(url);
    const q = url.searchParams.get("q");
    const events = q && q.toLowerCase().includes("access review")
      ? [accessReviewEvent]
      : [accessReviewEvent, backupPolicyEvent];
    return route.fulfill({ json: { access: operator, events, nextBefore: null } });
  });

  const table = await gotoActivityWithPausedClock(page, "/activity");
  await expect(table).toContainText("Quarterly access review");
  await expect(table).toContainText("Backup policy");
  await expect.poll(() => sessionRequests).toBeGreaterThanOrEqual(1);
  await expect.poll(() => activityQueries.length).toBeGreaterThanOrEqual(1);
  const sessionsAfterLoad = sessionRequests;
  const queriesAfterLoad = activityQueries.length;

  const searchInput = page.getByRole("searchbox", { name: "Search activity" });
  await searchInput.focus();
  await searchInput.pressSequentially("access");
  await page.clock.runFor(100);
  expect(activityQueries.length).toBe(queriesAfterLoad);

  await searchInput.pressSequentially(" review");
  await expect(searchInput).toHaveValue("access review");
  await page.clock.runFor(100);
  expect(activityQueries.length).toBe(queriesAfterLoad);

  const searchResponse = page.waitForResponse((response) =>
    activityPath.test(response.url()) && new URL(response.url()).searchParams.get("q") === "access review",
  );
  await page.clock.runFor(50);
  await searchResponse;
  await expect.poll(() =>
    activityQueries.slice(queriesAfterLoad).map((url) => url.searchParams.get("q")),
  ).toEqual(["access review"]);
  await page.clock.runFor(200);
  await expect(searchInput).toHaveValue("access review");
  await expect(table).toContainText("Quarterly access review");
  await expect(table).not.toContainText("Backup policy");

  expect(activityQueries.length - queriesAfterLoad).toBe(1);
  expect(sessionRequests).toBe(sessionsAfterLoad);

  // Clear search and toggle read mode: filter changes stay settled without re-fetching /api/session.
  await searchInput.fill("");
  await page.clock.runFor(200);
  await expect(page).not.toHaveURL(/[?&]q=/);
  await expect(searchInput).toHaveValue("");
  const allResponse = page.waitForResponse((response) =>
    activityPath.test(response.url())
      && new URL(response.url()).searchParams.get("reads") === "include"
      && new URL(response.url()).searchParams.get("q") === null,
  );
  await page.getByRole("radio", { name: "All", exact: true }).click();
  await expect(page).toHaveURL(/reads=include/);
  await allResponse;
  await expect.poll(() =>
    activityQueries.some((url) => url.searchParams.get("reads") === "include" && url.searchParams.get("q") === null),
  ).toBe(true);
  await page.clock.runFor(200);
  expect(sessionRequests).toBe(sessionsAfterLoad);

  // Leading and trailing spaces stay in the input while the API query receives trimmed q=access review.
  const queriesBeforePadded = activityQueries.length;
  await searchInput.focus();
  await searchInput.pressSequentially("  access review  ");
  await expect(searchInput).toHaveValue("  access review  ");
  await page.clock.runFor(149);
  expect(activityQueries.length).toBe(queriesBeforePadded);
  const paddedResponse = page.waitForResponse((response) =>
    activityPath.test(response.url()) && new URL(response.url()).searchParams.get("q") === "access review",
  );
  await page.clock.runFor(1);
  await paddedResponse;

  await expect.poll(() =>
    activityQueries.slice(queriesBeforePadded).map((url) => url.searchParams.get("q")),
  ).toEqual(["access review"]);
  await page.clock.runFor(200);
  await expect(searchInput).toHaveValue("  access review  ");
  expect(activityQueries.at(-1)?.searchParams.get("q")).toBe("access review");
  expect(sessionRequests).toBe(sessionsAfterLoad);

  // Opening an event peek before the 150 ms search debounce fires cancels the pending search and keeps peek open.
  await searchInput.fill("");
  await page.clock.runFor(200);
  await expect(page).not.toHaveURL(/[?&]q=/);
  await expect(table).toContainText("Backup policy");
  const queriesBeforeCancel = activityQueries.length;

  await searchInput.fill("pol");
  await page.clock.runFor(100);
  expect(activityQueries.slice(queriesBeforeCancel).some((url) => url.searchParams.get("q") === "pol")).toBe(false);
  await table.getByRole("link", { name: "Policy revision published" }).click();

  const peek = page.getByRole("dialog", { name: "Policy revision published" });
  await expect(peek).toBeVisible();
  await expect(page).toHaveURL(/peek=109/);

  await page.clock.runFor(350);
  await expect(peek).toBeVisible();
  await expect(page).toHaveURL(/peek=109/);
  await expect(page).not.toHaveURL(/[?&]q=/);
  expect(activityQueries.slice(queriesBeforeCancel).some((url) => url.searchParams.get("q") === "pol")).toBe(false);
  expect(sessionRequests).toBe(sessionsAfterLoad);
});

test("gates the record picker by session capability, rejects foreign workspace responses, and never swallows 403 responses", async ({ page }) => {
  const pureAdmin: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "priya-shah",
    role: "operator",
    presets: ["administrator"],
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
  };
  const otherWorkspaceOperator: WorkspaceAccess = {
    workspaceId: "other-workspace",
    memberId: "other-operator",
    role: "operator",
  };
  let sessionAccess: WorkspaceAccess = pureAdmin;
  let sessionRequests = 0;
  await mockSession(page, {
    access: () => sessionAccess,
    onSessionRequest: () => { sessionRequests += 1; },
  });

  const unauthorizedRequests: string[] = [];
  for (const forbidden of [
    "**/api/controls*",
    "**/api/vendors*",
    "**/api/program/policies*",
    "**/api/program/scope*",
  ]) {
    await page.route(forbidden, (route) => {
      unauthorizedRequests.push(route.request().url());
      return route.fulfill({ status: 403, json: { error: "capability_required" } });
    });
  }
  await page.route("**/api/api-tokens*", (route) => route.fulfill({
    json: {
      access: sessionAccess,
      tokens: [{ id: "5", name: "CI deploy token" }],
    },
  }));
  let customRulesMode: "normal" | "foreign-access" | "verified-other" | "deny-403" = "normal";
  await page.route("**/api/custom-rules*", (route) => {
    if (customRulesMode === "deny-403") {
      return route.fulfill({ status: 403, json: { error: "capability_required" } });
    }
    if (customRulesMode === "foreign-access") {
      customRulesMode = "verified-other";
      return route.fulfill({
        json: {
          access: otherWorkspaceOperator,
          rules: [{ id: "foreign.rule", title: "Foreign workspace secret rule" }],
        },
      });
    }
    if (customRulesMode === "verified-other") {
      return route.fulfill({
        json: {
          access: otherWorkspaceOperator,
          rules: [{ id: "verified.rule", title: "Other workspace verified rule" }],
        },
      });
    }
    return route.fulfill({
      json: {
        access: pureAdmin,
        rules: [{ id: "backup.verified", title: "Backup restore verified" }],
      },
    });
  });
  await page.route("**/api/external-findings*", (route) => route.fulfill({
    json: {
      findings: [{ id: "ext-9", workspaceId: "third-workspace", title: "Foreign workspace finding" }],
      nextAfter: null,
    },
  }));

  const baseEvent = activityEvent("220", "api_token_created", "2026-12-07T10:00:00Z", priya, {
    apiTokenName: "CI deploy token",
  });
  await page.route(activityPath, (route) => route.fulfill({
    json: { access: sessionAccess, events: [baseEvent], nextBefore: null },
  }));

  await page.goto("/activity");
  await expect(page.getByRole("table", { name: "Activity events", exact: true })).toContainText("CI deploy token");

  // Pure Administrator lacks control, vendor, policy, and program scope read capabilities: Record picker stays hidden and makes zero requests.
  for (const restrictedType of ["Control", "Vendor", "Policy", "Scope entry"]) {
    await (await revealFilterCombobox(page, /^Record type/)).click();
    await page.getByRole("option", { name: restrictedType, exact: true }).click();
    await expect(page.getByRole("combobox", { name: /^Record(?! type)/ })).toHaveCount(0);
  }
  expect(unauthorizedRequests).toEqual([]);

  // Permitted record types (API token) render the Record picker with loaded options.
  await (await revealFilterCombobox(page, /^Record type/)).click();
  await page.getByRole("option", { name: "API token", exact: true }).click();
  const apiTokenRecordPicker = await revealFilterCombobox(page, /^Record(?! type)/);
  await expect(apiTokenRecordPicker).toBeVisible();
  await apiTokenRecordPicker.click();
  await expect(page.getByRole("option", { name: "CI deploy token", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  // Mismatched `payload.access` on a picker endpoint rejects foreign titles, avoids the generic warning, and rechecks /api/session.
  const sessionsBeforeAccessMismatch = sessionRequests;
  customRulesMode = "foreign-access";
  sessionAccess = otherWorkspaceOperator;
  await (await revealFilterCombobox(page, /^Record type/)).click();
  await page.getByRole("option", { name: "Custom rule", exact: true }).click();
  await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBeforeAccessMismatch);
  await expect(page.getByText("Could not load all custom rules")).toHaveCount(0);
  const customRuleRecordPicker = await revealFilterCombobox(page, /^Record(?! type)/);
  await expect(customRuleRecordPicker).toBeVisible();
  await customRuleRecordPicker.click();
  await expect(page.getByRole("option", { name: "Other workspace verified rule", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Foreign workspace secret rule" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // Mismatched item `workspaceId` on /api/external-findings rejects foreign titles, avoids the generic warning, and rechecks /api/session.
  const sessionsBeforeFindingsMismatch = sessionRequests;
  sessionAccess = pureAdmin;
  await (await revealFilterCombobox(page, /^Record type/)).click();
  await page.getByRole("option", { name: "External finding", exact: true }).click();
  await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBeforeFindingsMismatch);
  await expect(page.getByText("Foreign workspace finding")).toHaveCount(0);
  await expect(page.getByText("Could not load all external findings")).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: /^Record(?! type)/ })).toHaveCount(0);

  // Unexpected 403 from a permitted record picker endpoint is not swallowed as an empty list.
  const sessionsBefore403 = sessionRequests;
  customRulesMode = "deny-403";
  await (await revealFilterCombobox(page, /^Record type/)).click();
  await page.getByRole("option", { name: "Custom rule", exact: true }).click();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBefore403);
});

test("drops malformed URL filter parameters before calling the activity API", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/controls*", (route) => route.fulfill({
    json: { access: operator, controls: [], owners: [], nextBefore: null },
  }));
  await page.route("**/api/custom-rules*", (route) => route.fulfill({
    json: { access: operator, rules: [] },
  }));

  const event = activityEvent("230", "control_revised", "2026-12-07T10:00:00Z", priya, {
    controlId: "12",
    controlRevision: 1,
    controlTitle: "Access reviews",
  });
  const seenUrls: URL[] = [];
  await page.route(activityPath, (route) => {
    seenUrls.push(new URL(route.request().url()));
    return route.fulfill({ json: { access: operator, events: [event], nextBefore: null } });
  });

  await page.goto("/activity?recordType=control&recordId=not-a-number&before=abc&from=2026-12-10&to=2026-12-01");
  await expect(page.getByRole("table", { name: "Activity events", exact: true })).toContainText("Access reviews");
  await expect.poll(() => seenUrls.length).toBeGreaterThanOrEqual(1);
  const firstRequest = seenUrls[0]!;
  expect(firstRequest.searchParams.get("recordType")).toBe("control");
  expect(firstRequest.searchParams.get("recordId")).toBeNull();
  expect(firstRequest.searchParams.get("before")).toBeNull();
  expect(firstRequest.searchParams.get("from")).toBeNull();
  expect(firstRequest.searchParams.get("to")).toBeNull();

  const beforeBadSlug = seenUrls.length;
  await page.goto("/activity?recordType=custom_rule&recordId=../bad");
  await expect.poll(() => seenUrls.length).toBeGreaterThan(beforeBadSlug);
  const badSlugRequest = seenUrls.at(-1)!;
  expect(badSlugRequest.searchParams.get("recordType")).toBe("custom_rule");
  expect(badSlugRequest.searchParams.get("recordId")).toBeNull();

  const beforeUnsupported = seenUrls.length;
  await page.goto("/activity?recordType=change&recordId=12");
  await expect.poll(() => seenUrls.length).toBeGreaterThan(beforeUnsupported);
  const unsupportedRequest = seenUrls.at(-1)!;
  expect(unsupportedRequest.searchParams.get("recordType")).toBe("change");
  expect(unsupportedRequest.searchParams.get("recordId")).toBeNull();

  const beforeYear9999 = seenUrls.length;
  await page.goto("/activity?from=9999-01-01");
  await expect.poll(() => seenUrls.length).toBeGreaterThan(beforeYear9999);
  const year9999Request = seenUrls.at(-1)!;
  expect(year9999Request.searchParams.get("from")).toBeNull();
});

test("keeps the ISMS suggestion event types from the URL and names their rows", async ({ page }) => {
  await mockSession(page);
  const kinds = ["isms_register_suggestion_dismissed", "isms_register_suggestion_restored"];
  const events = kinds.map((kind, index) =>
    activityEvent(String(250 - index), kind, `2026-12-07T1${index}:00:00Z`, priya, { auditItemId: "software:vendor:4" }));
  const seenUrls: URL[] = [];
  await page.route(activityPath, (route) => {
    seenUrls.push(new URL(route.request().url()));
    return route.fulfill({ json: { access: operator, events, nextBefore: null } });
  });

  await page.goto(`/activity?kind=${kinds.join(",")}`);
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect(table.getByRole("row").filter({ has: page.getByRole("cell") })).toHaveCount(2);
  await expect(table).not.toContainText("Recorded activity");
  await expect(page).toHaveURL(new RegExp(`kind=${kinds.join("(,|%2C)")}`));
  expect(seenUrls.length).toBeGreaterThanOrEqual(1);
  expect(seenUrls.every((url) => url.searchParams.get("kind") === kinds.join(","))).toBe(true);
});

test("never shows raw member IDs as person labels, renders System actor, and marks deleted records", async ({ page }) => {
  await mockSession(page, {
    members: [
      ...defaultMockMembers,
      {
        memberId: "unnamed-member",
        displayName: "",
        contactEmail: "unnamed@northwind.example",
        role: "operator",
        deactivatedAt: null,
        identityLinked: false,
        codeExpiresAt: null,
        lastSignedInAt: "2026-12-07T06:00:00Z",
        exampleRoster: false,
      },
    ],
  });

  const unnamedPerson = person("unnamed-member", "");
  const deletedVendorEvent = activityEvent("245", "audit_vendor_read", "2026-12-07T14:00:00Z", unnamedPerson, {
    auditEngagementId: "eng-1",
    auditEngagementTitle: "2026 SOC 2 audit",
    auditItemId: "7",
    vendorName: null,
  });
  const deletedDsrEvent = {
    ...activityEvent("244", "dsr_created", "2026-12-07T13:30:00Z", priya, {
      auditItemId: "9",
      dsrRef: null,
    }),
    memberId: "departed-member-42",
    member: null,
  };
  const deletedInternalAuditEvent = activityEvent("243", "internal_audit_created", "2026-12-07T13:00:00Z", priya, {
    auditItemId: "11",
    internalAuditTitle: null,
  });
  const deletedDueDateControlEvent = activityEvent("242", "control_evidence_request_due_date_changed", "2026-12-07T12:30:00Z", priya, {
    controlId: "12",
    controlRevision: 1,
    controlTitle: null,
    auditItemId: "31",
    evidenceRequestPrompt: "Upload Q4 access review",
    previousDueOn: "2026-12-01",
    dueOn: "2026-12-10",
    dueChangeReason: "Audit window shifted",
  });
  const systemEvent = activityEvent("241", "oidc_policy_invalidated", "2026-12-07T12:00:00Z", systemActor);

  const events = [
    deletedVendorEvent,
    deletedDsrEvent,
    deletedInternalAuditEvent,
    deletedDueDateControlEvent,
    systemEvent,
  ];
  await page.route(activityPath, (route) => {
    const url = new URL(route.request().url());
    if (url.searchParams.get("actor") === "ghost-member-99") {
      return route.fulfill({ json: { access: operator, events: [], nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, events, nextBefore: null } });
  });

  await page.goto("/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  const rows = table.getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(rows).toHaveCount(5);

  // Deleted vendor, DSR, internal audit, and due-date-change control all render "No longer exists".
  await expect(rows.nth(0)).toContainText("Name not set");
  await expect(rows.nth(0)).toContainText("Vendor");
  await expect(rows.nth(0)).toContainText("No longer exists");

  await expect(rows.nth(1)).toContainText("Unknown member");
  await expect(rows.nth(1)).not.toContainText("departed-member-42");
  await expect(rows.nth(1)).toContainText("Data subject request");
  await expect(rows.nth(1)).toContainText("No longer exists");

  await expect(rows.nth(2)).toContainText("Internal audit");
  await expect(rows.nth(2)).toContainText("No longer exists");

  await expect(rows.nth(3)).toContainText("Control");
  await expect(rows.nth(3)).toContainText("No longer exists");

  // System actor renders "System" rather than "Name not set" or "Unknown member".
  await expect(rows.nth(4)).toContainText("System");
  await expect(rows.nth(4)).not.toContainText("Name not set");
  await expect(rows.nth(4)).not.toContainText("Unknown member");

  // Actor filter dropdown uses "Name not set" and "Unknown member" instead of raw member IDs.
  await (await revealFilterButton(page, /Actor|All actors/i)).click();
  await expect(page.getByRole("option", { name: "Name not set", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Unknown member", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "unnamed-member" })).toHaveCount(0);
  await expect(page.getByRole("option", { name: "departed-member-42" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // Unresolved URL actor ID never leaks raw ID into the empty-state summary or Export dialog.
  await page.goto("/activity?actor=departed-member-42");
  await expect(table).toContainText("Unknown member");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  const exportDialog = page.getByRole("dialog", { name: "Export activity" });
  await expect(exportDialog).toBeVisible();
  await expect(exportDialog).toContainText("Unknown member");
  await expect(exportDialog).not.toContainText("departed-member-42");
  await page.keyboard.press("Escape");

  await page.goto("/activity?actor=ghost-member-99");
  await expect(page.getByRole("heading", { name: "No matching activity" })).toBeVisible();
  await expect(page.getByRole("main")).toContainText("Unknown member");
  await expect(page.getByRole("main")).not.toContainText("ghost-member-99");
});

for (const [name, list, close] of [
  ["an event closed on a list whose address is written another way",
    "?reads=exclude&actor=priya-shah&actor=omar-haddad&kind=trust_center_settings_updated,control_revised", null],
  ["the actor quick filter on a list already filtered by that actor", "?actor=priya-shah", "Filter by this actor"],
  ["the record quick filter on a list already filtered by that record", "?recordType=trust_center", "Filter by Trust Center"],
] as const) {
  test(`leaves no extra step in history after ${name}`, async ({ page }) => {
    await mockSession(page);
    await page.route(activityPath, (route) => route.fulfill({
      json: {
        access: operator,
        events: [activityEvent("410", "trust_center_settings_updated", "2026-12-07T11:00:00Z", priya)],
        nextBefore: null,
      },
    }));
    const before = "/settings/activity?before=500";
    await page.goto(before);
    await page.goto(`/settings/activity${list}`);
    await page.getByRole("link", { name: "Trust Center settings updated" }).click();
    const peek = page.getByRole("dialog", { name: "Trust Center settings updated" });
    await expect(peek).toBeVisible();
    if (close === null) await page.keyboard.press("Escape");
    else await chooseFilter(page, peek, close);
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page).not.toHaveURL(/peek=/);
    await page.goBack();
    await expect(page).toHaveURL(before);
  });
}

test("returns to the list in one Back from any event opened on it, and leaves no extra step after closing", async ({ page }) => {
  await mockSession(page);
  await page.route(activityPath, (route) => route.fulfill({
    json: {
      access: operator,
      events: [
        activityEvent("410", "policy_revision_published", "2026-12-07T11:00:00Z", priya, {
          policyId: "7",
          policyRevision: 1,
          policyTitle: "Backup policy",
        }),
        activityEvent("409", "control_revised", "2026-12-07T10:00:00Z", omar, {
          controlId: "12",
          controlRevision: 2,
          controlTitle: "Quarterly access review",
        }),
      ],
      nextBefore: null,
    },
  }));

  await page.goto("/settings/activity?before=500");
  await expect(page.getByRole("link", { name: "Control revised" })).toBeVisible();
  await page.goto("/settings/activity?before=450");

  // Opening a second event while the first is open takes its place in history. The open event covers the list's links,
  // so the second one is opened from the keyboard.
  await page.getByRole("link", { name: "Policy revision published" }).click();
  await expect(page.getByRole("dialog", { name: "Policy revision published" })).toBeVisible();
  await page.getByRole("link", { name: "Control revised" }).press("Enter");
  await expect(page.getByRole("dialog", { name: "Control revised" })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL("/settings/activity?before=450");

  // Closing an event goes back to the list's own entry, so the next Back leaves the list.
  await page.getByRole("link", { name: "Policy revision published" }).click();
  await expect(page.getByRole("dialog", { name: "Policy revision published" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL("/settings/activity?before=450");
  await page.goBack();
  await expect(page).toHaveURL("/settings/activity?before=500");
});

test("supports J/K peek stepping, Browser Back, peek links and quick filters, and unavailable peek state", async ({ page }) => {
  let sessionRequests = 0;
  await mockSession(page, { onSessionRequest: () => { sessionRequests += 1; } });
  await page.route("**/api/vendors*", (route) => route.fulfill({
    json: { access: operator, vendors: [{ id: "12", name: "Payments processor" }] },
  }));
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access: operator, engagements: [{ id: "eng-soc2", title: "2026 SOC 2 audit" }] },
  }));
  await page.route("**/api/api-tokens*", (route) => route.fulfill({
    json: { access: operator, tokens: [{ id: "5", name: "CI deploy token" }] },
  }));

  const events = [
    activityEvent("305", "audit_vendor_read", "2026-12-07T14:00:00Z", omar, {
      auditEngagementId: "eng-soc2",
      auditEngagementTitle: "2026 SOC 2 audit",
      auditItemId: "12",
      vendorName: "Payments processor",
    }),
    activityEvent("304", "trust_center_settings_updated", "2026-12-07T13:30:00Z", priya),
    activityEvent("303", "custom_rule_created", "2026-12-07T13:00:00Z", priya, {
      customRuleId: "backup.verified",
      customRuleTitle: "Backup restore verified",
    }),
    activityEvent("302", "nonconformity_created", "2026-12-07T12:30:00Z", priya, {
      auditItemId: "21",
      nonconformityTitle: "Missing MFA on staging",
    }),
    activityEvent("301", "sign_in_throttled", "2026-12-07T12:00:00Z", priya, {
      signInThrottle: { scope: "source", attempts: 4, windowSeconds: 600, source: "198.51.100.4" },
    }),
    activityEvent("300", "restore_drill_recorded", "2026-12-07T11:30:00Z", priya, {
      restoreDrill: {
        id: "5",
        performedAt: "2026-12-07T11:30:00Z",
        sourceBackupDigest: `sha256:${"c".repeat(64)}`,
        verifyRecoveryPassed: true,
        durationSeconds: 1,
        notes: "Verified cleanly",
      },
    }),
    activityEvent("299", "api_token_created", "2026-12-07T11:00:00Z", priya, {
      apiTokenName: "CI deploy token",
    }),
  ];

  await page.route(activityPath, (route) => route.fulfill({
    json: { access: operator, events, nextBefore: null },
  }));

  const table = await gotoActivityWithPausedClock(page, "/activity?before=400");
  await expect(table).toContainText("Vendor viewed");
  await expect(table).toContainText("4 failed attempts in 10 minutes from 198.51.100.4");
  await expect.poll(() => sessionRequests).toBeGreaterThanOrEqual(1);
  const sessionsAfterLoad = sessionRequests;

  // Open peek on engagement-scoped vendor read: keeps `before=400`, sends zero extra /api/session calls,
  // and exposes vendor link + vendor and engagement quick filters.
  await table.getByRole("link", { name: "Vendor viewed" }).click();
  await expect(page).toHaveURL(/before=400/);
  await expect(page).toHaveURL(/peek=305/);
  const vendorPeek = page.getByRole("dialog", { name: "Vendor viewed" });
  await expect(vendorPeek).toBeVisible();
  await page.clock.runFor(500);
  expect(sessionRequests).toBe(sessionsAfterLoad);
  await expect(vendorPeek.getByRole("link", { name: "Open vendor", exact: true })).toHaveAttribute(
    "href",
    "/vendors?vendor=12",
  );
  await openFilterMenu(vendorPeek);
  await expect(page.getByRole("menuitem", { name: "Filter by this actor" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Filter by this vendor" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Filter by this audit engagement" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(vendorPeek).toBeVisible();

  // Step forward with J to Trust Center: footer link only, type-only quick filter uses plural copy, keeps `before=400`.
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/before=400/);
  await expect(page).toHaveURL(/peek=304/);
  const trustCenterPeek = page.getByRole("dialog", { name: "Trust Center settings updated" });
  await expect(trustCenterPeek).toBeVisible();
  await page.clock.runFor(500);
  expect(sessionRequests).toBe(sessionsAfterLoad);
  await expect(trustCenterPeek.getByRole("link", { name: "Open Trust Center", exact: true })).toHaveAttribute(
    "href",
    "/trust-center",
  );
  await openFilterMenu(trustCenterPeek);
  await expect(page.getByRole("menuitem", { name: "Open Trust Center" })).toHaveCount(0);
  await expect(page.getByRole("menuitem", { name: "Filter by Trust Center", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Filter by this Trust Center" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(trustCenterPeek).toBeVisible();

  // Step forward with J (`replace: true`) through Custom rule, Nonconformity, Sign-in throttling, Restore drill, and API token while keeping `before=400`.
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/before=400/);
  await expect(page).toHaveURL(/peek=303/);
  const customRulePeek = page.getByRole("dialog", { name: "Custom rule defined" });
  await expect(customRulePeek).toBeVisible();
  await page.clock.runFor(250);
  await expect(customRulePeek.getByRole("link", { name: "Open custom rule", exact: true })).toHaveAttribute(
    "href",
    "/tests?custom=backup.verified",
  );

  await page.keyboard.press("j");
  await expect(page).toHaveURL(/before=400/);
  await expect(page).toHaveURL(/peek=302/);
  const nonconformityPeek = page.getByRole("dialog", { name: "Nonconformity created" });
  await expect(nonconformityPeek).toBeVisible();
  await page.clock.runFor(250);
  const nonconformityLink = nonconformityPeek.getByRole("link", { name: "Open nonconformity", exact: true });
  await expect(nonconformityLink).toHaveAttribute("href", "/corrective-actions?nonconformity=21");

  // Sign-in throttling: dedicated PeekBlock without duplicate collapsible in Record and details (`showExpandableDetails={false}`).
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/before=400/);
  await expect(page).toHaveURL(/peek=301/);
  const throttlePeek = page.getByRole("dialog", { name: "Sign-in attempts throttled" });
  await expect(throttlePeek).toBeVisible();
  await page.clock.runFor(250);
  const throttleRegion = throttlePeek.getByRole("region", { name: "Sign-in throttling" });
  await expect(throttleRegion).toBeVisible();
  await expect(throttleRegion).toContainText("10 minutes");
  await expect(throttleRegion).toContainText("198.51.100.4");
  await expect(throttlePeek.getByRole("region", { name: "Record and details" }).getByRole("button")).toHaveCount(0);

  // Restore drill: singular "1 second" and no duplicate collapsible in Record and details.
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/before=400/);
  await expect(page).toHaveURL(/peek=300/);
  const drillPeek = page.getByRole("dialog", { name: "Restore drill recorded" });
  await expect(drillPeek).toBeVisible();
  await page.clock.runFor(250);
  const drillRegion = drillPeek.getByRole("region", { name: "Restore drill" });
  await expect(drillRegion).toContainText("1 second");
  await expect(drillRegion).not.toContainText("1 seconds");
  await expect(drillPeek.getByRole("region", { name: "Record and details" }).getByRole("button")).toHaveCount(0);

  await page.keyboard.press("j");
  await expect(page).toHaveURL(/before=400/);
  await expect(page).toHaveURL(/peek=299/);
  const tokenPeek = page.getByRole("dialog", { name: "API token created" });
  await expect(tokenPeek).toBeVisible();
  await page.clock.runFor(250);
  await openFilterMenu(tokenPeek);
  await expect(page.getByRole("menuitem", { name: "Filter by API tokens", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Filter by this API token" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(tokenPeek).toBeVisible();

  // Step back with K to Restore drill (zero extra /api/session calls), then single-step Browser Back closes peek while keeping `before=400`.
  await page.keyboard.press("k");
  await expect(page).toHaveURL(/before=400/);
  await expect(page).toHaveURL(/peek=300/);
  await expect(drillPeek).toBeVisible();
  await page.clock.runFor(500);
  expect(sessionRequests).toBe(sessionsAfterLoad);
  await page.clock.resume();

  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/before=400/);
  await expect(page).not.toHaveURL(/peek=/);

  // Quick-filter actions update URL filters and close the peek.
  await table.getByRole("link", { name: "API token created" }).click();
  await expect(tokenPeek).toBeVisible();
  await chooseFilter(page, tokenPeek, "Filter by API tokens");
  await expect(page).toHaveURL(/recordType=api_token/);
  await expect(page).not.toHaveURL(/recordId=/);
  await expect(page).not.toHaveURL(/before=/);
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await table.getByRole("link", { name: "Vendor viewed" }).click();
  await expect(vendorPeek).toBeVisible();
  await chooseFilter(page, vendorPeek, "Filter by this audit engagement");
  await expect(page).toHaveURL(/recordType=engagement/);
  await expect(page).toHaveURL(/recordId=eng-soc2/);
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await table.getByRole("link", { name: "Vendor viewed" }).click();
  await expect(vendorPeek).toBeVisible();
  await chooseFilter(page, vendorPeek, "Filter by this vendor");
  await expect(page).toHaveURL(/recordType=vendor/);
  await expect(page).toHaveURL(/recordId=12/);
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // Unavailable peek URL renders an explicit state with Close clearing ?peek=.
  await page.goto("/activity?peek=999999");
  const missingPeek = page.getByRole("dialog", { name: "Activity event" });
  await expect(missingPeek).toBeVisible();
  await expect(missingPeek).toContainText("This event is not on this page");
  await missingPeek.getByRole("button", { name: "Close", exact: true }).click();
  await expect(missingPeek).toHaveCount(0);
  await expect(page).not.toHaveURL(/peek=/);
});
