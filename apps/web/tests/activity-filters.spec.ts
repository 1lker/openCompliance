import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  activityEvent,
  activityPath,
  mockSession,
  operator,
  priya,
} from "./support/activityMocks";

const exportPath = /\/api\/workspace\/activity\/export(?:\?|$)/;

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

  const recordTypeCombobox = page.getByRole("combobox", { name: /^Record type/ });
  const recordCombobox = page.getByRole("combobox", { name: /^Record(?! type)/ });

  // Pure Administrator lacks control, vendor, policy, and program scope read capabilities: Record picker stays hidden and makes zero requests.
  for (const restrictedType of ["Control", "Vendor", "Policy", "Scope entry"]) {
    await recordTypeCombobox.click();
    await page.getByRole("option", { name: restrictedType, exact: true }).click();
    await expect(recordCombobox).toHaveCount(0);
  }
  expect(unauthorizedRequests).toEqual([]);

  // Permitted record types (API token) render the Record picker with loaded options.
  await recordTypeCombobox.click();
  await page.getByRole("option", { name: "API token", exact: true }).click();
  await expect(recordCombobox).toBeVisible();
  await recordCombobox.click();
  await expect(page.getByRole("option", { name: "CI deploy token", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  // Mismatched `payload.access` on a picker endpoint rejects foreign titles, avoids the generic warning, and rechecks /api/session.
  const sessionsBeforeAccessMismatch = sessionRequests;
  customRulesMode = "foreign-access";
  sessionAccess = otherWorkspaceOperator;
  await recordTypeCombobox.click();
  await page.getByRole("option", { name: "Custom rule", exact: true }).click();
  await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBeforeAccessMismatch);
  await expect(page.getByText("Could not load all custom rules")).toHaveCount(0);
  await expect(recordCombobox).toBeVisible();
  await recordCombobox.click();
  await expect(page.getByRole("option", { name: "Other workspace verified rule", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Foreign workspace secret rule" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // Mismatched item `workspaceId` on /api/external-findings rejects foreign titles, avoids the generic warning, and rechecks /api/session.
  const sessionsBeforeFindingsMismatch = sessionRequests;
  sessionAccess = pureAdmin;
  await recordTypeCombobox.click();
  await page.getByRole("option", { name: "External finding", exact: true }).click();
  await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBeforeFindingsMismatch);
  await expect(page.getByText("Foreign workspace finding")).toHaveCount(0);
  await expect(page.getByText("Could not load all external findings")).toHaveCount(0);
  await expect(recordCombobox).toHaveCount(0);

  // Unexpected 403 from a permitted record picker endpoint is not swallowed as an empty list.
  const sessionsBefore403 = sessionRequests;
  customRulesMode = "deny-403";
  await recordTypeCombobox.click();
  await page.getByRole("option", { name: "Custom rule", exact: true }).click();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect.poll(() => sessionRequests).toBeGreaterThan(sessionsBefore403);
});
