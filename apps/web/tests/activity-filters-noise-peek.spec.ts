import { expect, test } from "@playwright/test";
import {
  activityEvent,
  activityPath,
  mockSession,
  omar,
  operator,
  priya,
} from "./support/activityMocks";

test(
  "aligns compact date filters, keeps rows above the fold at 360 px, and renders one Clear filters action on filtered empty state",
  { tag: ["@narrow", "@tablet"] },
  async ({ page }) => {
    await mockSession(page);

    const events = [
      activityEvent("502", "control_revised", "2026-12-07T14:30:00Z", priya, {
        controlId: "12",
        controlRevision: 3,
        controlTitle: "Quarterly access review",
      }),
      activityEvent("501", "policy_revision_published", "2026-12-07T10:15:00Z", omar, {
        policyId: "42",
        policyRevision: 2,
        policyTitle: "Access control policy",
      }),
    ];

    await page.route(activityPath, (route) => {
      const url = new URL(route.request().url());
      if (url.searchParams.get("q") === "zzz-no-match-9999") {
        return route.fulfill({ json: { access: operator, events: [], nextBefore: null } });
      }
      return route.fulfill({ json: { access: operator, events, nextBefore: null } });
    });

    const viewport = page.viewportSize() ?? { width: 1440, height: 900 };
    const isNarrow = viewport.width < 640;

    await page.goto("/settings/activity");
    const table = page.getByRole("table", { name: "Activity events", exact: true });
    await expect(table).toBeVisible();
    await expect(table).toContainText("Quarterly access review");

    // Table rows under a day heading render time without repeating the year/date while keeping full ISO datetime.
    const firstTime = table.locator('tbody time[datetime="2026-12-07T14:30:00Z"]').first();
    await expect(firstTime).toBeVisible();
    const rowTimeText = (await firstTime.textContent())?.trim() ?? "";
    expect(rowTimeText).toMatch(/^\d{2}:\d{2} UTC$/);

    // No horizontal overflow at the document or table container level at any viewport.
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
    expect(overflow).toBe(false);
    const tableScrollOverflow = await table.evaluate((el) => {
      const container = el.parentElement;
      return container ? container.scrollWidth > container.clientWidth + 1 : false;
    });
    expect(tableScrollOverflow).toBe(false);

    if (isNarrow) {
      // Default 360 px view keeps the first event row above the fold.
      const firstRowBox = await table.locator("tbody tr").first().boundingBox();
      expect(firstRowBox).not.toBeNull();
      expect(firstRowBox!.y + firstRowBox!.height).toBeLessThanOrEqual(viewport.height);

      // Navigating with an active secondary filter still keeps rows above the fold (secondary drawer starts collapsed).
      await page.goto("/settings/activity?recordType=member");
      await expect(table).toBeVisible();
      const filteredRowBox = await table.locator("tbody tr").first().boundingBox();
      expect(filteredRowBox).not.toBeNull();
      expect(filteredRowBox!.y).toBeLessThan(viewport.height - 40);

      // Expanding Filters shows full-width date inputs aligned with the selector controls above them.
      await page.getByRole("button", { name: /^Filters/ }).click();
      const recordTypeBox = await page.getByRole("combobox", { name: /^Record type/ }).locator("..").boundingBox();
      const fromBox = await page.getByLabel("From (UTC)").locator("..").boundingBox();
      const toBox = await page.getByLabel("To (UTC)").locator("..").boundingBox();
      expect(recordTypeBox).not.toBeNull();
      expect(fromBox).not.toBeNull();
      expect(toBox).not.toBeNull();
      expect(Math.abs(fromBox!.width - recordTypeBox!.width)).toBeLessThanOrEqual(4);
      expect(Math.abs(toBox!.width - recordTypeBox!.width)).toBeLessThanOrEqual(4);
    } else {
      // Desktop and tablet date labels are visually hidden (srOnly), matching sibling selectors in height and alignment.
      const fromLabelBox = await page.locator("label", { hasText: "From (UTC)" }).boundingBox();
      const toLabelBox = await page.locator("label", { hasText: "To (UTC)" }).boundingBox();
      expect(fromLabelBox).not.toBeNull();
      expect(toLabelBox).not.toBeNull();
      expect(fromLabelBox!.height).toBeLessThanOrEqual(2);
      expect(toLabelBox!.height).toBeLessThanOrEqual(2);

      const fromBox = await page.getByLabel("From (UTC)").locator("..").boundingBox();
      const toBox = await page.getByLabel("To (UTC)").locator("..").boundingBox();
      const recordTypeBox = await page.getByRole("combobox", { name: /^Record type/ }).locator("..").boundingBox();
      expect(fromBox).not.toBeNull();
      expect(toBox).not.toBeNull();
      expect(recordTypeBox).not.toBeNull();
      expect(Math.abs(fromBox!.y - toBox!.y)).toBeLessThanOrEqual(2);
      expect(Math.abs(fromBox!.height - recordTypeBox!.height)).toBeLessThanOrEqual(4);
      if (viewport.width <= 800) {
        // At 768 px, Record type and From/To sit on the same wrapped row with matching top alignment.
        expect(Math.abs(fromBox!.y - recordTypeBox!.y)).toBeLessThanOrEqual(2);
      }
    }

    // Filtered empty state renders exactly one Clear filters button and clears back to populated rows.
    await page.goto("/settings/activity?q=zzz-no-match-9999");
    const clearButtons = page.getByRole("button", { name: "Clear filters", exact: true });
    await expect(clearButtons).toHaveCount(1);
    await clearButtons.click();
    await expect(page).toHaveURL(/\/settings\/activity$/);
    await expect(table).toContainText("Quarterly access review");
  },
);

test("links policy events to their policy record and names audit feedback items instead of raw Audit item IDs", async ({ page }) => {
  await mockSession(page);

  const policyEvent = activityEvent("602", "policy_revision_published", "2026-12-07T11:00:00Z", priya, {
    policyId: "42",
    policyRevision: 2,
    policyTitle: "Access control policy",
  });
  const feedbackEvent = activityEvent("601", "audit_feedback_recorded", "2026-12-07T10:30:00Z", omar, {
    auditEngagementId: "eng-1",
    auditEngagementTitle: "SOC 2 Type II",
    auditItemId: "5",
    auditFeedbackItemTitle: "Synthetic change approval #102",
  });

  await page.route(activityPath, (route) => route.fulfill({
    json: { access: operator, events: [policyEvent, feedbackEvent], nextBefore: null },
  }));

  await page.goto("/settings/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect(table).toBeVisible();

  // Policy row links directly to /policies/42 rather than bare /policies.
  const policyLink = table.getByRole("link", { name: "Access control policy, revision 2", exact: true });
  await expect(policyLink).toHaveAttribute("href", "/policies/42");

  // Policy peek footer also opens /policies/42.
  await table.getByRole("link", { name: "Policy revision published", exact: true }).click();
  const policyPeek = page.getByRole("dialog", { name: "Policy revision published" });
  await expect(policyPeek).toBeVisible();
  await expect(policyPeek.getByRole("link", { name: "Open policy", exact: true })).toHaveAttribute("href", "/policies/42");
  await page.keyboard.press("Escape");
  await expect(policyPeek).toHaveCount(0);

  // Audit feedback row names the reviewed item and omits raw "Audit item 5".
  const feedbackRow = table.locator("tbody tr").nth(1);
  await expect(feedbackRow).toContainText("Synthetic change approval #102");
  await expect(feedbackRow).not.toContainText("Audit item 5");

  // Audit feedback peek likewise names the reviewed item without raw "Audit item 5".
  await feedbackRow.getByRole("link", { name: "Audit feedback recorded", exact: true }).click();
  const feedbackPeek = page.getByRole("dialog", { name: "Audit feedback recorded" });
  await expect(feedbackPeek).toBeVisible();
  await expect(feedbackPeek).toContainText("Synthetic change approval #102");
  await expect(feedbackPeek).not.toContainText("Audit item 5");
});

test("opens wide event peek without repeated timestamp, repeated primary link, raw Event ID, or duplicate Close", async ({ page }) => {
  await mockSession(page);

  const controlEvent = activityEvent("8842", "control_revised", "2026-12-07T10:15:00Z", priya, {
    controlId: "12",
    controlRevision: 3,
    controlTitle: "Quarterly access review",
  });
  const vendorReadEvent = activityEvent("8841", "audit_vendor_read", "2026-12-07T09:45:00Z", omar, {
    auditEngagementId: "eng-soc2",
    auditEngagementTitle: "2026 SOC 2 audit",
    auditItemId: "19",
    vendorName: "Payments processor",
  });

  await page.route(activityPath, (route) => route.fulfill({
    json: { access: operator, events: [controlEvent, vendorReadEvent], nextBefore: null },
  }));

  await page.goto("/settings/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect(table).toBeVisible();

  await table.getByRole("link", { name: "Control revised", exact: true }).click();
  const controlPeek = page.getByRole("dialog", { name: "Control revised" });
  await expect(controlPeek).toBeVisible();

  // Wide drawer size (>= 640 px at 1440 px viewport).
  const controlPeekBox = await controlPeek.boundingBox();
  expect(controlPeekBox).not.toBeNull();
  expect(controlPeekBox!.width).toBeGreaterThanOrEqual(640);

  // Single timestamp, single primary record link (in footer only), and no raw integer Event ID.
  await expect(controlPeek.locator('time[datetime="2026-12-07T10:15:00Z"]')).toHaveCount(1);
  await expect(controlPeek.locator('a[href="/controls/12"]')).toHaveCount(1);
  await expect(controlPeek.getByRole("button", { name: /Copy event ID/i })).toHaveCount(0);
  await expect(controlPeek).not.toContainText("8842");

  // Secondary link (audit engagement) stays linked while primary vendor link appears once (in footer).
  await page.keyboard.press("j");
  const vendorPeek = page.getByRole("dialog", { name: "Vendor viewed" });
  await expect(vendorPeek).toBeVisible();
  await expect(vendorPeek.locator('a[href="/vendors?vendor=19"]')).toHaveCount(1);
  await expect(vendorPeek.locator('a[href="/audits/engagements?engagement=eng-soc2"]')).toHaveCount(1);

  // Unavailable event peek keeps wide width and renders exactly one Close button.
  await page.goto("/settings/activity?peek=999999");
  const missingPeek = page.getByRole("dialog", { name: "Activity event" });
  await expect(missingPeek).toBeVisible();
  const missingPeekBox = await missingPeek.boundingBox();
  expect(missingPeekBox).not.toBeNull();
  expect(missingPeekBox!.width).toBeGreaterThanOrEqual(640);
  const closeButtons = missingPeek.getByRole("button", { name: "Close", exact: true });
  await expect(closeButtons).toHaveCount(1);
  await closeButtons.click();
  await expect(missingPeek).toHaveCount(0);
  await expect(page).not.toHaveURL(/peek=/);
});
