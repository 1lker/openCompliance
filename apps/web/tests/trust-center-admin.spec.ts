import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  PublicSubprocessor,
  TrustCenterDocument,
  TrustCenterOverview,
  TrustCenterSettings,
} from "../src/trust-center/types";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};

const administratorOnly: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "ada-lin",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marcus-lee",
  role: "reviewer",
};

const priya = person("priya-shah", "Priya Shah");

const publishedDoc: TrustCenterDocument = {
  id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  documentId: "42",
  documentTitle: "SOC 2 Type II Report",
  documentVersion: 2,
  fileName: "soc2-type-ii-2026.pdf",
  contentType: "application/pdf",
  sizeBytes: 245760,
  digest: `sha256:${"ab".repeat(32)}`,
  publicTitle: "SOC 2 Type II Report (2026)",
  publicSummary: "Independent auditor report covering the 2026 observation period.",
  status: "published",
  publishedAt: "2026-12-05T10:00:00Z",
  publishedBy: priya,
  withdrawnAt: null,
  withdrawnBy: null,
};

const withdrawnDoc: TrustCenterDocument = {
  id: "f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3",
  documentId: "19",
  documentTitle: "Penetration test summary 2025",
  documentVersion: 1,
  fileName: "pentest-2025.pdf",
  contentType: "application/pdf",
  sizeBytes: 98304,
  digest: `sha256:${"cd".repeat(32)}`,
  publicTitle: "Penetration test summary (2025)",
  publicSummary: null,
  status: "withdrawn",
  publishedAt: "2026-11-01T08:30:00Z",
  publishedBy: priya,
  withdrawnAt: "2026-12-02T14:15:00Z",
  withdrawnBy: priya,
};

const sampleSubprocessors: PublicSubprocessor[] = [
  { name: "Example Cloud", processingRole: "subprocessor", status: "in_use" },
  { name: "Northwind Mail", processingRole: "subprocessor", status: "in_use" },
];

function makeOverview(overrides: Partial<TrustCenterOverview> = {}): TrustCenterOverview {
  const documents = overrides.documents ?? [];
  const publishedCount = overrides.publishedCount ?? documents.filter((d) => d.status === "published").length;
  const withdrawnCount = overrides.withdrawnCount ?? documents.filter((d) => d.status === "withdrawn").length;
  return {
    access: operator,
    documentStorageAvailable: true,
    settings: {
      slug: operator.workspaceId,
      title: "Trust Center",
      summary: null,
      subprocessorsEnabled: false,
      updatedAt: null,
      updatedBy: null,
    },
    documents,
    publishedCount,
    withdrawnCount,
    subprocessors: [],
    ...overrides,
  };
}

async function signedInAs(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

async function openNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  return page.getByRole("dialog", { name: "Navigation", exact: true });
}

test("shows empty Trust Center state with link to public page and disabled subprocessor list", async ({ page }) => {
  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: makeOverview() }));

  await page.goto("/trust-center");
  await expect(page.getByRole("heading", { name: "Trust Center", exact: true, level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open public page", exact: true })).toHaveAttribute("href", "/trust/northwind");
  await expect(page.getByRole("link", { name: "/trust/northwind", exact: true })).toHaveAttribute("href", "/trust/northwind");
  await expect(page.getByRole("button", { name: "Publish document", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No documents published yet", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Turn on", exact: true })).toBeVisible();
});

test("publishes an existing evidence document via FormDrawer and opens its peek in the URL", async ({ page }) => {
  let overview = makeOverview();
  const publishRequests: unknown[] = [];

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        limits: { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf"] },
        documents: [
          {
            id: "42",
            title: "SOC 2 Type II Report",
            classification: "confidential",
            ownerMemberId: operator.memberId,
            owner: priya,
            latestVersion: 2,
            latestFileName: "soc2-type-ii-2026.pdf",
            latestContentType: "application/pdf",
            latestSizeBytes: 245760,
            latestDigest: publishedDoc.digest,
            latestUploadedAt: "2026-12-04T09:00:00Z",
            latestUploadedByMemberId: operator.memberId,
            latestUploadedBy: priya,
          },
        ],
        total: 1,
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/documents\/42(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        document: {
          id: "42",
          title: "SOC 2 Type II Report",
          classification: "confidential",
          ownerMemberId: operator.memberId,
          owner: priya,
          latestVersion: 2,
          latestFileName: "soc2-type-ii-2026.pdf",
          latestContentType: "application/pdf",
          latestSizeBytes: 245760,
          latestDigest: publishedDoc.digest,
          latestUploadedAt: "2026-12-04T09:00:00Z",
          latestUploadedByMemberId: operator.memberId,
          latestUploadedBy: priya,
        },
        versions: [
          {
            version: 2,
            fileName: "soc2-type-ii-2026.pdf",
            contentType: "application/pdf",
            sizeBytes: 245760,
            digest: publishedDoc.digest,
            uploadedAt: "2026-12-04T09:00:00Z",
            uploadedByMemberId: operator.memberId,
            uploadedBy: priya,
          },
        ],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/trust-center/documents", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    publishRequests.push(route.request().postDataJSON());
    overview = makeOverview({ documents: [publishedDoc] });
    return route.fulfill({ status: 201, json: { access: operator, document: publishedDoc } });
  });

  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Publish document" });
  await expect(drawer).toBeVisible();

  await drawer.getByLabel("Evidence document").click();
  await page.getByRole("option", { name: "SOC 2 Type II Report" }).click();
  await expect(drawer.getByLabel("Version")).toContainText("Version 2");

  await drawer.getByLabel("Public title").fill("SOC 2 Type II Report (2026)");
  await drawer.getByLabel("Public summary").fill("Independent auditor report covering the 2026 observation period.");

  // Cancel with unsaved input asks before discarding.
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(drawer).toBeVisible();

  await drawer.getByRole("button", { name: "Publish document", exact: true }).click();
  await expect(drawer).toBeHidden();
  await expect(notifications(page)).toContainText("Document published");

  expect(publishRequests).toHaveLength(1);
  expect(publishRequests[0]).toMatchObject({
    workspaceId: "northwind",
    memberId: "priya-shah",
    documentId: "42",
    version: 2,
    publicTitle: "SOC 2 Type II Report (2026)",
    publicSummary: "Independent auditor report covering the 2026 observation period.",
  });

  // Saved record opens in the peek and stays in the URL.
  await expect(page).toHaveURL(new RegExp(`/trust-center\\?document=${publishedDoc.id}$`));
  const peek = page.getByRole("dialog", { name: publishedDoc.publicTitle });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Download public copy", exact: true })).toHaveAttribute(
    "href",
    `/api/public/trust-center/northwind/documents/${publishedDoc.id}/download`,
  );
  await expect(peek.getByRole("link", { name: "Open in Evidence", exact: true })).toHaveAttribute(
    "href",
    "/evidence?section=documents&document=42",
  );
});

test("opens and closes document peek and persists status filter in the URL", async ({ page }) => {
  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({ json: makeOverview({ documents: [publishedDoc, withdrawnDoc] }) }),
  );

  await page.goto("/trust-center");
  const table = page.getByRole("table", { name: "Trust Center documents" });
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();
  await expect(table.getByRole("link", { name: withdrawnDoc.publicTitle })).toBeVisible();

  // Filter to withdrawn and confirm URL preserves filter across reload.
  await page.getByRole("radio", { name: "Withdrawn", exact: true }).click();
  await expect(page).toHaveURL("/trust-center?status=withdrawn");
  await expect(table.getByRole("link", { name: withdrawnDoc.publicTitle })).toBeVisible();
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toHaveCount(0);

  await page.reload();
  await expect(page).toHaveURL("/trust-center?status=withdrawn");
  await expect(table.getByRole("link", { name: withdrawnDoc.publicTitle })).toBeVisible();
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toHaveCount(0);

  // Switch back to All, open peek, reload, and close peek.
  await page.getByRole("radio", { name: "All", exact: true }).click();
  await expect(page).toHaveURL("/trust-center");
  await table.getByRole("link", { name: publishedDoc.publicTitle }).click();
  await expect(page).toHaveURL(`/trust-center?document=${publishedDoc.id}`);
  const peek = page.getByRole("dialog", { name: publishedDoc.publicTitle });
  await expect(peek).toBeVisible();

  await page.reload();
  await expect(page.getByRole("dialog", { name: publishedDoc.publicTitle })).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: publishedDoc.publicTitle })).toBeHidden();
  await expect(page).toHaveURL("/trust-center");
});

test("withdraws a published document via MoreMenu with confirm AlertDialog and retry on error", async ({ page }) => {
  let overview = makeOverview({ documents: [publishedDoc] });
  let attempts = 0;
  const withdrawBodies: unknown[] = [];

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(`**/api/trust-center/documents/${publishedDoc.id}/withdraw`, (route) => {
    attempts += 1;
    withdrawBodies.push(route.request().postDataJSON());
    if (attempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    const withdrawn: TrustCenterDocument = {
      ...publishedDoc,
      status: "withdrawn",
      withdrawnAt: "2026-12-06T12:00:00Z",
      withdrawnBy: priya,
    };
    overview = makeOverview({ documents: [withdrawn] });
    return route.fulfill({ status: 200, json: { access: operator, document: withdrawn } });
  });

  await page.goto("/trust-center");
  await page.getByRole("button", { name: `Actions for ${publishedDoc.publicTitle}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Withdraw document", exact: true }).click();

  const dialog = page.getByRole("alertdialog", { name: `Withdraw ${publishedDoc.publicTitle}?` });
  await expect(dialog).toBeVisible();

  // Cancel sends no mutation.
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(attempts).toBe(0);

  // Confirming hits 500 first -> dialog stays open with Retry; Retry succeeds.
  await page.getByRole("button", { name: `Actions for ${publishedDoc.publicTitle}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Withdraw document", exact: true }).click();
  await dialog.getByRole("button", { name: "Withdraw document", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Retry", exact: true })).toBeVisible();

  await dialog.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(notifications(page)).toContainText("Document withdrawn");
  expect(withdrawBodies[0]).toEqual({ workspaceId: "northwind", memberId: "priya-shah" });

  // Row status updates to Withdrawn and Withdraw action is removed from the row menu.
  await expect(page.getByRole("table", { name: "Trust Center documents" }).getByText("Withdrawn", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: `Actions for ${publishedDoc.publicTitle}`, exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Withdraw document", exact: true })).toHaveCount(0);
});

test("toggles the read-only subprocessor list on and off with confirm dialog", async ({ page }) => {
  let settings: TrustCenterSettings = {
    slug: operator.workspaceId,
    title: "Trust Center",
    summary: null,
    subprocessorsEnabled: false,
    updatedAt: null,
    updatedBy: null,
  };
  const updates: unknown[] = [];

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({ json: makeOverview({ settings, subprocessors: sampleSubprocessors }) }),
  );
  await page.route("**/api/trust-center/settings", (route) => {
    const body = route.request().postDataJSON() as { subprocessorsEnabled: boolean };
    updates.push(body);
    settings = {
      ...settings,
      subprocessorsEnabled: body.subprocessorsEnabled,
      updatedAt: "2026-12-06T12:30:00Z",
      updatedBy: priya,
    };
    return route.fulfill({ status: 200, json: { access: operator, settings } });
  });

  await page.goto("/trust-center");
  const subprocessorsRegion = page.getByRole("region", { name: "Subprocessor list", exact: true });
  await expect(subprocessorsRegion.getByRole("link", { name: "Vendors", exact: true })).toHaveAttribute("href", "/vendors");
  const subprocessorTable = subprocessorsRegion.getByRole("table", { name: "Subprocessors" });
  await expect(subprocessorTable.getByText("Example Cloud", { exact: true })).toBeVisible();
  await expect(subprocessorTable.getByText("Northwind Mail", { exact: true })).toBeVisible();

  // Turn on immediately via section secondary action.
  await subprocessorsRegion.getByRole("button", { name: "Turn on", exact: true }).click();
  await expect(notifications(page)).toContainText("Subprocessor list turned on");
  expect(updates[0]).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    subprocessorsEnabled: true,
  });

  // Turning off lives in MoreMenu -> AlertDialog.
  await expect(subprocessorsRegion.getByRole("button", { name: "Turn on", exact: true })).toHaveCount(0);
  await subprocessorsRegion.getByRole("button", { name: "Subprocessor list actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Turn off", exact: true }).click();
  const dialog = page.getByRole("alertdialog", { name: "Turn off public subprocessor list?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Turn off", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(notifications(page)).toContainText("Subprocessor list turned off");
  expect(updates[1]).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    subprocessorsEnabled: false,
  });
  await expect(subprocessorsRegion.getByRole("button", { name: "Turn on", exact: true })).toBeVisible();
});

test("refuses non-operator roles and administrators without program management without calling the API", async ({ page }) => {
  for (const access of [reviewer, administratorOnly]) {
    await page.unrouteAll();
    await signedInAs(page, access);
    let trustCenterReads = 0;
    await page.route(/\/api\/trust-center(?:\?|$)/, (route) => {
      trustCenterReads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/trust-center");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true }), access.memberId).toBeVisible();
    expect(trustCenterReads, access.memberId).toBe(0);
  }
});

test("recovers on Retry after an initial error and keeps loaded rows under a refresh failure banner", async ({ page }) => {
  let failReads = true;
  const overview = makeOverview({ documents: [publishedDoc] });

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    failReads
      ? route.fulfill({ status: 500, json: { error: "internal_error" } })
      : route.fulfill({ json: overview }),
  );
  await page.route("**/api/trust-center/settings", (route) =>
    route.fulfill({
      status: 200,
      json: {
        access: operator,
        settings: { ...overview.settings, subprocessorsEnabled: true },
      },
    }),
  );

  await page.goto("/trust-center");
  const alert = page.getByRole("main").getByRole("alert");
  await expect(alert).toBeVisible();

  failReads = false;
  await alert.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();
  await expect(alert).toHaveCount(0);

  // Trigger a background invalidation refresh failure while keeping loaded rows visible.
  failReads = true;
  await page.getByRole("button", { name: "Turn on", exact: true }).click();
  const warning = page.getByRole("main").getByRole("status").filter({ hasText: "Trust Center could not be refreshed" });
  await expect(warning).toBeVisible();
  await expect(page.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();

  failReads = false;
  await warning.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(warning).toHaveCount(0);
  await expect(page.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();
});

test("hides Publish document and shows NotSetUp when private document storage is unavailable", async ({ page }) => {
  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({ json: makeOverview({ documentStorageAvailable: false }) }),
  );

  await page.goto("/trust-center");
  await expect(page.getByRole("button", { name: "Publish document", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Document storage", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open Setup check", exact: true })).toHaveAttribute("href", "/setup-check");
});

test("navigates to Trust Center from the workspace navigation and opens a document peek", { tag: "@matrix" }, async ({ page }) => {
  await signedInAs(page, operator);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-06T12:00:00Z",
        dueSoonDays: 7,
        asked: [],
        groups: {
          overdue: { total: 0, items: [], nextCursor: null },
          dueSoon: { total: 0, items: [], nextCursor: null },
          upcoming: { total: 0, items: [], nextCursor: null },
          waiting: { total: 0, items: [], nextCursor: null },
          noDate: { total: 0, items: [], nextCursor: null },
        },
      },
    }),
  );
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({ json: makeOverview({ documents: [publishedDoc], subprocessors: sampleSubprocessors }) }),
  );

  await page.goto("/my-work");
  await (await openNavigation(page)).getByRole("link", { name: "Trust Center", exact: true }).click();
  await expect(page).toHaveURL("/trust-center");
  await expect(page.getByRole("heading", { name: "Trust Center", exact: true, level: 1 })).toBeVisible();

  await page.getByRole("table", { name: "Trust Center documents" }).getByRole("link", { name: publishedDoc.publicTitle }).click();
  await expect(page.getByRole("dialog", { name: publishedDoc.publicTitle })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: publishedDoc.publicTitle })).toBeHidden();
});
