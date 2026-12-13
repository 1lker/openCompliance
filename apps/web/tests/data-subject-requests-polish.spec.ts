import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestPage,
  DataSubjectRequestSummary,
} from "../src/data-subject-requests/types";
import { revealFilterCombobox } from "./support/filterBar";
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

function makePage(
  rows: DataSubjectRequestSummary[],
  allRows: DataSubjectRequestSummary[] = rows,
): DataSubjectRequestPage {
  return {
    access: privacyOperator,
    canReadRequesterDetails: true,
    canManage: true,
    settings: { dueSoonDays: null, retentionDays: null, updatedAt: null },
    counts: {
      total: allRows.length,
      open: allRows.filter((row) => row.closedAt === null).length,
      onTrack: allRows.filter((row) => row.queueState === "on_track").length,
      dueSoon: allRows.filter((row) => row.queueState === "due_soon").length,
      overdue: allRows.filter((row) => row.queueState === "overdue").length,
      closedOnTime: allRows.filter((row) => row.queueState === "closed_on_time").length,
      closedLate: allRows.filter((row) => row.queueState === "closed_late").length,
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

test("state filter options carry workspace-wide counts, update URL and rows to match each bucket, and clear", async ({ page }) => {
  await mockSession(page);
  const overdueRow = makeSummary({
    id: "301",
    requesterRef: "DSR-2026-0103",
    queueState: "overdue",
    identityVerificationStatus: "requested",
  });
  const onTrackRowA = makeSummary({
    id: "302",
    requesterRef: "DSR-2026-0102",
    queueState: "on_track",
    identityVerificationStatus: "verified",
  });
  const onTrackRowB = makeSummary({
    id: "303",
    requesterRef: "DSR-2026-0104",
    queueState: "on_track",
    identityVerificationStatus: "verified",
  });
  const allRows = [overdueRow, onTrackRowA, onTrackRowB];

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
    const queueState = new URL(route.request().url()).searchParams.get("queueState");
    const filtered = queueState ? allRows.filter((row) => row.queueState === queueState) : allRows;
    return route.fulfill({ json: makePage(filtered, allRows) });
  });

  await page.goto("/data-subject-requests");
  const table = page.getByRole("table", { name: "Data subject requests" });
  const rows = table.locator("tbody tr");

  await expect(rows).toHaveCount(3);
  await expect(page.getByRole("search", { name: "Filter data subject requests" })).toContainText("1 overdue");

  // The options name every bucket with its workspace-wide count.
  await (await revealFilterCombobox(page, "Queue state")).click();
  await expect(page.getByRole("option", { name: "Overdue · 1", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "On track · 2", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Closed on time · 0", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Closed late · 0", exact: true })).toBeVisible();

  // Selecting Overdue filters the URL and table rows to the 1 overdue request.
  await page.getByRole("option", { name: "Overdue · 1", exact: true }).click();
  await expect(page).toHaveURL(/queueState=overdue/);
  await expect(rows).toHaveCount(1);
  await expect(table).toContainText("DSR-2026-0103");
  await expect(table).not.toContainText("DSR-2026-0102");
  await expect(table).not.toContainText("DSR-2026-0104");

  // Switching to On track filters to the 2 on-track requests; the counts stay workspace-wide.
  await (await revealFilterCombobox(page, "Queue state")).click();
  await expect(page.getByRole("option", { name: "Overdue · 1", exact: true })).toBeVisible();
  await page.getByRole("option", { name: "On track · 2", exact: true }).click();
  await expect(page).toHaveURL(/queueState=on_track/);
  await expect(rows).toHaveCount(2);
  await expect(table).toContainText("DSR-2026-0102");
  await expect(table).toContainText("DSR-2026-0104");
  await expect(table).not.toContainText("DSR-2026-0103");

  // Clearing the filters restores all 3 rows.
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).not.toHaveURL(/queueState=/);
  await expect(rows).toHaveCount(3);
  await expect(table).toContainText("DSR-2026-0103");
  await expect(table).toContainText("DSR-2026-0102");
  await expect(table).toContainText("DSR-2026-0104");
});

test(
  "peek and full-page titles list every requested right while table cells keep compact text with full accessible name",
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

    // Desktop row links open the side peek directly; narrow rows link straight to the record page,
    // so open the peek URL directly at narrow viewports to check the full multi-right peek title there too.
    if (/peek=(?:dsr(?::|%3A))?302/.test((await rowLink.getAttribute("href")) ?? "")) {
      await rowLink.click();
    } else {
      await page.goto("/data-subject-requests?peek=dsr:302");
    }
    await expect(page).toHaveURL(/peek=dsr(%3A|:)302/);
    const peek = page.getByRole("dialog", { name: /DSR-2026-0102/ });
    await expect(peek).toBeVisible();
    const peekHeading = peek.getByRole("heading", { level: 2 }).first();
    await expect(peekHeading).toContainText("DSR-2026-0102");
    await expect(peekHeading).toContainText("Erasure");
    await expect(peekHeading).toContainText("Restriction");
    await expect(peekHeading).toContainText("Portability");
    await expect(peekHeading).not.toContainText("+2");

    await peek.getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page).toHaveURL(/request=302/);
    const heading = page.getByRole("heading", { level: 1 });
    await expect(heading).toContainText("DSR-2026-0102");
    await expect(heading).toContainText("Erasure");
    await expect(heading).toContainText("Restriction");
    await expect(heading).toContainText("Portability");
    await expect(heading).not.toContainText("+2");
  },
);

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
