import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { PublicSubprocessor, TrustCenterDocument, TrustCenterOverview } from "../src/trust-center/types";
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

const priya = person("priya-shah", "Priya Shah");

const publishedDoc: TrustCenterDocument = {
  id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  documentId: "42",
  documentTitle: "Access review register",
  documentVersion: 1,
  fileName: "access-review-register.csv",
  contentType: "text/csv",
  sizeBytes: 213,
  digest: `sha256:${"ab".repeat(32)}`,
  publicTitle: "Access review register",
  publicSummary: null,
  status: "published",
  publishedAt: "2026-12-09T21:15:00Z",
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
      title: "Northwind Trust Center",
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

test("public Trust Center hides Subprocessors section and count when enabled with no entries", async ({ browser, baseURL, viewport }) => {
  let subprocessors: PublicSubprocessor[] = [];
  const anonymous = await browser.newContext({ baseURL, viewport });
  try {
    await anonymous.route("**/api/public/trust-center/northwind", (route) =>
      route.fulfill({
        status: 200,
        json: {
          slug: "northwind",
          title: "Northwind Trust Center",
          summary: null,
          updatedAt: "2026-12-09T21:17:00Z",
          documents: [
            {
              id: publishedDoc.id,
              title: publishedDoc.publicTitle,
              summary: null,
              fileName: publishedDoc.fileName,
              contentType: publishedDoc.contentType,
              sizeBytes: publishedDoc.sizeBytes,
              publishedAt: publishedDoc.publishedAt,
              downloadPath: `/api/public/trust-center/northwind/documents/${publishedDoc.id}/download`,
            },
          ],
          subprocessorsEnabled: true,
          subprocessors,
        } satisfies components["schemas"]["PublicTrustCenter"],
      }),
    );

    const page = await anonymous.newPage();
    await page.goto("/trust/northwind");
    await expect(page.getByRole("region", { name: "Published documents" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Subprocessors" })).toHaveCount(0);
    await expect(page.locator("dt")).toHaveCount(2);

    // Once an active subprocessor exists, the section and fact appear.
    subprocessors = sampleSubprocessors;
    await page.reload();
    await expect(page.getByRole("region", { name: "Subprocessors" })).toBeVisible();
    await expect(page.locator("dt")).toHaveCount(3);
  } finally {
    await anonymous.close();
  }
});

test("admin page opens public page in a new tab and copies the full public URL", async ({ page }) => {
  await page.addInitScript(() => {
    const writes: string[] = [];
    Object.defineProperty(window, "__copiedTrustCenterLinks", { value: writes, configurable: true });
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: async (value: string) => {
          writes.push(value);
        },
      },
      configurable: true,
    });
  });

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({ json: makeOverview({ documents: [publishedDoc] }) }),
  );

  await page.goto("/trust-center");

  // Direct link in facts opens in a new tab.
  const publicLink = page.getByRole("link", { name: "/trust/northwind", exact: true });
  await expect(publicLink).toHaveAttribute("href", "/trust/northwind");
  await expect(publicLink).toHaveAttribute("target", "_blank");
  await expect(publicLink).toHaveAttribute("rel", /noopener/);

  // Header menu item also opens in a new tab.
  await page.getByRole("button", { name: "More Trust Center actions", exact: true }).click();
  const openMenuItem = page.getByRole("menuitem", { name: "Open public page", exact: true });
  await expect(openMenuItem).toHaveAttribute("href", "/trust/northwind");
  await expect(openMenuItem).toHaveAttribute("target", "_blank");
  await expect(openMenuItem).toHaveAttribute("rel", /noopener/);
  await page.keyboard.press("Escape");

  // Copy link copies the full absolute public address.
  const copyButton = page.getByRole("button", { name: "Copy link", exact: true });
  await expect(copyButton).toBeVisible();
  await copyButton.click();

  const expectedFullUrl = `${new URL(page.url()).origin}/trust/northwind`;
  await expect.poll(() =>
    page.evaluate(() => (window as unknown as { __copiedTrustCenterLinks?: string[] }).__copiedTrustCenterLinks ?? []),
  ).toEqual([expectedFullUrl]);
});

test("admin page reflects subprocessor visibility truthfully when turned on with zero vs active subprocessors", async ({ page }) => {
  let overview = makeOverview({
    settings: {
      slug: operator.workspaceId,
      title: "Northwind Trust Center",
      summary: null,
      subprocessorsEnabled: true,
      updatedAt: null,
      updatedBy: null,
    },
    subprocessors: [],
  });

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));

  await page.goto("/trust-center");
  const visibilityFact = page.locator("dt", { hasText: "Subprocessor list" }).locator("+ dd");
  await expect(visibilityFact.locator('[data-status-form="plain"]')).toHaveCount(1);

  // With an active subprocessor, the visibility status switches to "on".
  overview = makeOverview({
    settings: {
      slug: operator.workspaceId,
      title: "Northwind Trust Center",
      summary: null,
      subprocessorsEnabled: true,
      updatedAt: null,
      updatedBy: null,
    },
    subprocessors: sampleSubprocessors,
  });
  await page.reload();
  await expect(visibilityFact.locator('[data-status-form="on"]')).toHaveCount(1);
});

test(
  "admin published documents table preserves column order across desktop and 768 px tablet",
  { tag: ["@tablet"] },
  async ({ page }) => {
    await signedInAs(page, operator);
    await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
      route.fulfill({ json: makeOverview({ documents: [publishedDoc] }) }),
    );

    await page.goto("/trust-center");
    const table = page.getByRole("table", { name: "Trust Center documents" });
    await expect(table).toBeVisible();
    const headers = await table.getByRole("columnheader").allInnerTexts();
    const publishedIdx = headers.findIndex((h) => h.trim() === "Published");
    const statusIdx = headers.findIndex((h) => h.trim() === "Status");
    expect(publishedIdx).toBeGreaterThan(-1);
    expect(statusIdx).toBeGreaterThan(-1);
    expect(publishedIdx).toBeLessThan(statusIdx);
  },
);

test("publish drawer disables submit until a document is chosen, shows classifications, and confirms Internal/Confidential disclosure", async ({ page }) => {
  let overview = makeOverview();
  const publishRequests: unknown[] = [];

  const mockLimits: components["schemas"]["DocumentLimits"] = {
    maxBytes: 8 * 1024 * 1024,
    contentTypes: ["application/pdf", "text/csv"],
  };

  const internalVersion: components["schemas"]["DocumentVersion"] = {
    version: 1,
    fileName: "access-review-register.csv",
    contentType: "text/csv",
    sizeBytes: 213,
    digest: publishedDoc.digest,
    uploadedAt: "2026-12-08T10:00:00Z",
    uploadedByMemberId: operator.memberId,
    uploadedBy: priya,
    retentionDueAt: null,
    tombstonedAt: null,
  };
  const internalDoc: components["schemas"]["Document"] = {
    id: "42",
    title: "Access review register",
    classification: "internal",
    ownerMemberId: operator.memberId,
    owner: priya,
    createdAt: "2026-12-08T10:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: priya,
    versionCount: 1,
    currentVersion: internalVersion,
  };

  const confidentialVersion: components["schemas"]["DocumentVersion"] = {
    version: 2,
    fileName: "soc2-type-ii-2026.pdf",
    contentType: "application/pdf",
    sizeBytes: 245760,
    digest: `sha256:${"ef".repeat(32)}`,
    uploadedAt: "2026-12-09T10:00:00Z",
    uploadedByMemberId: operator.memberId,
    uploadedBy: priya,
    retentionDueAt: null,
    tombstonedAt: null,
  };
  const confidentialDoc: components["schemas"]["Document"] = {
    id: "43",
    title: "SOC 2 Type II Report",
    classification: "confidential",
    ownerMemberId: operator.memberId,
    owner: priya,
    createdAt: "2026-12-09T10:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: priya,
    versionCount: 2,
    currentVersion: confidentialVersion,
  };

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        limits: mockLimits,
        documents: [internalDoc, confidentialDoc],
        total: 2,
        nextBefore: null,
      } satisfies components["schemas"]["DocumentPage"],
    }),
  );
  await page.route(/\/api\/documents\/42(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        limits: mockLimits,
        document: internalDoc,
        versions: [internalVersion],
        nextBefore: null,
      } satisfies components["schemas"]["DocumentDetail"],
    }),
  );
  await page.route(/\/api\/documents\/43(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        limits: mockLimits,
        document: confidentialDoc,
        versions: [confidentialVersion],
        nextBefore: null,
      } satisfies components["schemas"]["DocumentDetail"],
    }),
  );
  await page.route("**/api/trust-center/documents", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as { documentId: string };
    publishRequests.push(body);
    const created: TrustCenterDocument = body.documentId === "42"
      ? publishedDoc
      : {
        ...publishedDoc,
        id: "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5",
        documentId: "43",
        documentTitle: confidentialDoc.title,
        documentVersion: 2,
        fileName: confidentialVersion.fileName,
        contentType: confidentialVersion.contentType,
        sizeBytes: confidentialVersion.sizeBytes,
        digest: confidentialVersion.digest,
        publicTitle: confidentialDoc.title,
      };
    overview = makeOverview({ documents: [...overview.documents, created] });
    return route.fulfill({ status: 201, json: { access: operator, document: created } });
  });

  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Publish document" });
  await expect(drawer).toBeVisible();

  // Submit stays disabled with a status reason until a document is chosen.
  const submitButton = drawer.getByRole("button", { name: "Publish document", exact: true });
  await expect(submitButton).toBeDisabled();
  await expect(drawer.getByRole("status").filter({ hasText: /\S/ })).toBeVisible();

  // Picker options expose each document's classification.
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  const internalOption = page.getByRole("option", { name: /Access review register.*Internal/i });
  const confidentialOption = page.getByRole("option", { name: /SOC 2 Type II Report.*Confidential/i });
  await expect(internalOption).toBeVisible();
  await expect(confidentialOption).toBeVisible();

  // Choosing an Internal document enables submit; submitting asks for confirmation without blocking.
  await internalOption.click();
  await expect(drawer.getByRole("combobox", { name: "Version", exact: true })).toContainText("Version 1");
  await expect(submitButton).toBeEnabled();

  await submitButton.click();
  expect(publishRequests).toHaveLength(0);
  const confirmDialog = page.getByRole("alertdialog");
  await expect(confirmDialog).toBeVisible();

  // Cancelling keeps the drawer open and sends no write.
  await confirmDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(confirmDialog).toBeHidden();
  await expect(drawer).toBeVisible();
  expect(publishRequests).toHaveLength(0);

  // Confirming publishes the Internal document.
  await submitButton.click();
  await expect(confirmDialog).toBeVisible();
  await confirmDialog.getByRole("button", { name: /Publish/i }).click();
  await expect(confirmDialog).toBeHidden();
  await expect(drawer).toBeHidden();
  await expect(notifications(page)).toContainText("Document published");
  expect(publishRequests).toHaveLength(1);

  // Close peek and repeat with a Confidential document.
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  await page.getByRole("option", { name: /SOC 2 Type II Report.*Confidential/i }).click();
  await expect(drawer.getByRole("combobox", { name: "Version", exact: true })).toContainText("Version 2");
  await submitButton.click();
  expect(publishRequests).toHaveLength(1);
  await expect(confirmDialog).toBeVisible();
  await confirmDialog.getByRole("button", { name: /Publish/i }).click();
  await expect(confirmDialog).toBeHidden();
  await expect(drawer).toBeHidden();
  expect(publishRequests).toHaveLength(2);
});

test("published document peek renders each timestamp once without repeating", async ({ page }) => {
  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({ json: makeOverview({ documents: [publishedDoc, withdrawnDoc] }) }),
  );

  await page.goto(`/trust-center?document=${publishedDoc.id}`);
  const publishedPeek = page.getByRole("dialog", { name: publishedDoc.publicTitle });
  await expect(publishedPeek).toBeVisible();
  await expect(publishedPeek.locator(`time[datetime="${publishedDoc.publishedAt}"]`)).toHaveCount(1);

  await page.goto(`/trust-center?document=${withdrawnDoc.id}`);
  const withdrawnPeek = page.getByRole("dialog", { name: withdrawnDoc.publicTitle });
  await expect(withdrawnPeek).toBeVisible();
  await expect(withdrawnPeek.locator(`time[datetime="${withdrawnDoc.withdrawnAt}"]`)).toHaveCount(1);
  await expect(withdrawnPeek.locator(`time[datetime="${withdrawnDoc.publishedAt}"]`)).toHaveCount(1);
});
