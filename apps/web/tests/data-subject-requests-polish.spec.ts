import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestPage,
  DataSubjectRequestSummary,
} from "../src/data-subject-requests/types";
import { person } from "./support/people";

const priya = person("priya-shah", "Priya Shah");

const privacyOperator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: priya.id,
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "privacy", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

function makeSummary(overrides: Partial<DataSubjectRequestSummary> = {}): DataSubjectRequestSummary {
  return {
    id: "301",
    requesterRef: "DSR-2026-0101",
    receivedOn: "2026-11-13",
    intakeChannel: "email",
    processingRole: "controller",
    requesterType: "customer_user",
    requestTypes: ["access"],
    summary: "Customer data request.",
    ownerMemberId: priya.id,
    owner: priya,
    identityVerificationStatus: "verified",
    initialDueOn: "2026-12-13",
    effectiveDueOn: "2026-12-13",
    extensionApplied: false,
    extensionMonths: 0,
    clockPaused: false,
    totalPausedDays: 0,
    queueState: "on_track",
    outcome: null,
    respondedOn: null,
    answeredLate: false,
    closedAt: null,
    anonymisedAt: null,
    art19Applicable: false,
    art19NoticeStatus: "not_applicable",
    createdAt: "2026-11-13T09:00:00Z",
    updatedAt: "2026-11-13T09:00:00Z",
    ...overrides,
  };
}

function makeDetail(summary: DataSubjectRequestSummary): DataSubjectRequestDetail {
  return {
    ...summary,
    identityVerificationMethod: "Account email confirmation",
    identityVerifiedOn: summary.identityVerificationStatus === "verified" ? "2026-11-14" : null,
    extensionReason: null,
    extensionNotifiedOn: null,
    extendedDueOn: null,
    extensionNoticeDueOn: summary.initialDueOn,
    deadlineRuleSummary: "GDPR Art. 12(3)",
    pauses: [],
    activePause: null,
    steps: {
      intakeDone: true,
      verificationDone: summary.identityVerificationStatus === "verified",
      assessmentDone: false,
      executionDone: false,
      deliveryDone: false,
    },
    art19RecipientsNote: null,
    art19NotifiedOn: null,
    thirdPartyRightsRedacted: false,
    refusalReason: null,
    refusalLegalBasis: null,
    responseEvidenceRef: null,
    effectiveDueOnAtClose: null,
    closedBy: null,
    anonymisedBy: null,
    createdBy: priya,
    updatedBy: priya,
    affectedSystems: [],
    selectedEngagementIds: [],
    events: [],
    eventsTotal: 0,
    eventsNextBefore: null,
    requesterDetails: {
      fullName: "Samira Patel",
      contactEmail: "samira@example.test",
      contactDetails: null,
      identifyingNotes: null,
    },
  };
}

function makePage(rows: DataSubjectRequestSummary[]): DataSubjectRequestPage {
  return {
    access: privacyOperator,
    canReadRequesterDetails: true,
    canManage: true,
    settings: { dueSoonDays: null, retentionDays: null, updatedAt: null },
    counts: {
      total: rows.length,
      open: rows.filter((row) => row.closedAt === null).length,
      onTrack: rows.filter((row) => row.queueState === "on_track").length,
      dueSoon: rows.filter((row) => row.queueState === "due_soon").length,
      overdue: rows.filter((row) => row.queueState === "overdue").length,
      closedOnTime: rows.filter((row) => row.queueState === "closed_on_time").length,
      closedLate: rows.filter((row) => row.queueState === "closed_late").length,
      eligibleForRetention: 0,
    },
    requests: rows,
    total: rows.length,
    nextBefore: null,
  };
}

async function mockSession(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: privacyOperator }));
}

test("count filters show underlined link affordance, distinguish active state, and toggle off", async ({ page }) => {
  await mockSession(page);
  const overdueRow = makeSummary({
    id: "301",
    requesterRef: "DSR-2026-0103",
    queueState: "overdue",
    identityVerificationStatus: "requested",
  });
  const onTrackRow = makeSummary({
    id: "302",
    requesterRef: "DSR-2026-0102",
    queueState: "on_track",
    identityVerificationStatus: "verified",
  });
  const allRows = [overdueRow, onTrackRow];

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
    const queueState = new URL(route.request().url()).searchParams.get("queueState");
    const filtered = queueState ? allRows.filter((row) => row.queueState === queueState) : allRows;
    return route.fulfill({ json: makePage(filtered) });
  });

  await page.goto("/data-subject-requests");
  const overdueLink = page.getByRole("link", { name: /^Overdue:/ });
  const onTrackLink = page.getByRole("link", { name: /^On track:/ });
  await expect(overdueLink).toBeVisible();
  await expect(onTrackLink).toBeVisible();

  const textFontWeight = (link: Locator) =>
    link.evaluate((el) => {
      const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
      const textNode = walker.nextNode();
      return Number(getComputedStyle(textNode?.parentElement ?? el).fontWeight);
    });

  // Inactive counts present underline link affordance and no aria-current.
  await expect(overdueLink).not.toHaveAttribute("aria-current", "true");
  const inactiveDecoration = await overdueLink.evaluate((el) => getComputedStyle(el).textDecorationLine);
  expect(inactiveDecoration).toContain("underline");
  const inactiveWeight = await textFontWeight(overdueLink);

  // Selecting Overdue filters the list, marks it current, drops its resting underline, raises its weight, and sets href to clear.
  await overdueLink.click();
  await page.mouse.move(0, 0);
  await expect(page).toHaveURL(/queueState=overdue/);
  await expect(overdueLink).toHaveAttribute("aria-current", "true");
  await expect(onTrackLink).not.toHaveAttribute("aria-current", "true");
  await expect(overdueLink).not.toHaveAttribute("href", /queueState=overdue/);

  const activeDecoration = await overdueLink.evaluate((el) => getComputedStyle(el).textDecorationLine);
  const activeWeight = await textFontWeight(overdueLink);
  const siblingDecoration = await onTrackLink.evaluate((el) => getComputedStyle(el).textDecorationLine);
  expect(activeDecoration).not.toContain("underline");
  expect(siblingDecoration).toContain("underline");
  expect(activeWeight).toBeGreaterThan(inactiveWeight);

  // Clicking the active count toggles the filter off and restores underline affordance.
  await overdueLink.click();
  await page.mouse.move(0, 0);
  await expect(page).not.toHaveURL(/queueState=/);
  await expect(overdueLink).not.toHaveAttribute("aria-current", "true");
  const restoredDecoration = await overdueLink.evaluate((el) => getComputedStyle(el).textDecorationLine);
  expect(restoredDecoration).toContain("underline");
});

test(
  "full-page title lists every requested right while table cells keep compact text with full accessible name",
  { tag: "@narrow" },
  async ({ page }) => {
    await mockSession(page);
    const multiRight = makeSummary({
      id: "302",
      requesterRef: "DSR-2026-0102",
      requestTypes: ["erasure", "restriction", "portability"],
    });
    const detail = makeDetail(multiRight);

    await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
      route.fulfill({ json: makePage([multiRight]) }),
    );
    await page.route(/\/api\/data-subject-requests\/302(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: privacyOperator,
          canReadRequesterDetails: true,
          canManage: true,
          settings: { dueSoonDays: null, retentionDays: null, updatedAt: null },
          request: detail,
        },
      }),
    );

    await page.goto("/data-subject-requests");
    const table = page.getByRole("table", { name: "Data subject requests" });
    const rowLink = table.getByRole("link", { name: /DSR-2026-0102.*Erasure.*Restriction.*Portability/ });
    await expect(rowLink).toBeVisible();
    await expect(rowLink).toHaveText(/DSR-2026-0102.*\+2/);

    await page.goto("/data-subject-requests?request=302");
    const heading = page.getByRole("heading", { level: 1 });
    await expect(heading).toContainText("DSR-2026-0102");
    await expect(heading).toContainText("Erasure");
    await expect(heading).toContainText("Restriction");
    await expect(heading).toContainText("Portability");
    await expect(heading).not.toContainText("+2");
  },
);

test("verification status uses done for Verified and waiting (plain) for Requested and Pending in light and dark", async ({ page }) => {
  await mockSession(page);
  const verifiedRow = makeSummary({
    id: "301",
    requesterRef: "DSR-2026-0101",
    identityVerificationStatus: "verified",
  });
  const requestedRow = makeSummary({
    id: "302",
    requesterRef: "DSR-2026-0102",
    identityVerificationStatus: "requested",
  });
  const pendingRow = makeSummary({
    id: "303",
    requesterRef: "DSR-2026-0103",
    identityVerificationStatus: "pending",
  });

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: makePage([verifiedRow, requestedRow, pendingRow]) }),
  );

  await page.goto("/data-subject-requests");
  const table = page.getByRole("table", { name: "Data subject requests" });

  for (const theme of ["light", "dark"] as const) {
    await page.evaluate((mode) => {
      document.documentElement.setAttribute("data-theme", mode);
    }, theme);

    const verifiedCell = table.locator("tr", { hasText: "DSR-2026-0101" }).locator("td").last();
    const requestedCell = table.locator("tr", { hasText: "DSR-2026-0102" }).locator("td").last();
    const pendingCell = table.locator("tr", { hasText: "DSR-2026-0103" }).locator("td").last();

    await expect(verifiedCell.locator('[data-status-form="done"]')).toBeVisible();
    await expect(requestedCell.locator('[data-status-form="plain"]')).toBeVisible();
    await expect(requestedCell.locator('[data-status-form="progress"]')).toHaveCount(0);
    await expect(requestedCell.locator("svg")).toHaveCount(1);
    await expect(pendingCell.locator('[data-status-form="plain"]')).toBeVisible();
    await expect(pendingCell.locator('[data-status-form="progress"]')).toHaveCount(0);
    await expect(pendingCell.locator("svg")).toHaveCount(1);
  }
});

test("retention settings delegates upper-bound enforcement to the server and surfaces server errors", async ({ page }) => {
  await mockSession(page);
  const submittedValues: Array<number | null> = [];

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: makePage([makeSummary()]) }),
  );
  await page.route("**/api/data-subject-requests/settings", (route) => {
    const body = route.request().postDataJSON() as { retentionDays: number | null };
    submittedValues.push(body.retentionDays);
    return route.fulfill({ status: 400, json: { error: "invalid_input" } });
  });

  await page.goto("/data-subject-requests");
  await page.getByRole("button", { name: "More data subject request actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Retention settings" }).click();

  const dialog = page.getByRole("dialog", { name: "Retention settings" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("textbox", { name: /^Closed-request retention/ }).fill("70000");
  await dialog.getByRole("button", { name: "Save settings", exact: true }).click();

  await expect.poll(() => submittedValues).toEqual([70000]);
  await expect(dialog.getByRole("alert")).toBeVisible();
});

test("log form gives each right checkbox a secondary description separate from its plain label", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: makePage([makeSummary()]) }),
  );
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: privacyOperator, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: privacyOperator, members: [priya], nextBefore: null } }),
  );

  await page.goto("/data-subject-requests");
  await page.getByRole("button", { name: "Log request", exact: true }).first().click();

  const drawer = page.getByRole("dialog", { name: "Log data subject request" });
  await expect(drawer).toBeVisible();

  const rightsGroup = drawer.getByRole("group", { name: /Rights requested/i });
  const checkboxes = rightsGroup.getByRole("checkbox");
  await expect(checkboxes).toHaveCount(7);

  for (let index = 0; index < 7; index += 1) {
    const box = checkboxes.nth(index);
    const describedBy = await box.getAttribute("aria-describedby");
    expect(describedBy).toBeTruthy();
    const accessibleName = await box.evaluate((el) => {
      const labelledBy = el.getAttribute("aria-labelledby");
      if (labelledBy) {
        return labelledBy.split(/\s+/).map((id) => document.getElementById(id)?.textContent ?? "").join(" ").trim();
      }
      return el.getAttribute("aria-label") ?? el.closest("label")?.textContent?.trim() ?? "";
    });
    expect(accessibleName).not.toMatch(/Art\.\s*\d+/);
  }
});
