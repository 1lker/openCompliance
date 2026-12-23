import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import {
  type TrustCenterDocument,
  type TrustCenterOverview,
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
  access: "public",
  unstamped: false,
  downloadCount: 0,
};

function makeOverview(overrides: Partial<TrustCenterOverview> = {}): TrustCenterOverview {
  const documents = overrides.documents ?? [];
  const publishedCount = overrides.publishedCount ?? documents.filter((d) => d.status === "published").length;
  const withdrawnCount = overrides.withdrawnCount ?? documents.filter((d) => d.status === "withdrawn").length;
  return {
    access: operator,
    documentStorageAvailable: true,
    settings: {
      slug: operator.workspaceId,
      publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
      title: "Trust Center",
      summary: null,
      publicVisible: true,
      indexingEnabled: true,
      questionnaireUploadsEnabled: false,
      privacyRequestsEnabled: false,
      subprocessorsEnabled: false,
      updatedAt: null,
      updatedBy: null,
      frameworksEnabled: false,
      ndaText: null,
      ndaVersion: null,
      accessDays: 30,
      contactEmail: null,
      privacyUrl: null,
      links: [],
      autoApproveDomains: [],
      ndaExempt: [],
      brandAccent: null,
      design: "classic",
      faviconUrl: null,
      faqs: [],
      commitments: [],
      hiddenSections: [],
      customDomain: null,
    },
    documents,
    publishedCount,
    withdrawnCount,
    subprocessors: [],
    frameworks: [],
    pendingRequestCount: 0,
    emailAvailable: false,
    ...overrides,
  };
}

async function signedInAs(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

test("publishes an existing evidence document via FormDrawer and opens its peek in the URL", async ({ page }) => {
  let overview = makeOverview();
  const publishRequests: unknown[] = [];

  const mockVersion: components["schemas"]["DocumentVersion"] = {
    version: 2,
    fileName: "soc2-type-ii-2026.pdf",
    contentType: "application/pdf",
    sizeBytes: 245760,
    digest: publishedDoc.digest,
    uploadedAt: "2026-12-04T09:00:00Z",
    uploadedByMemberId: operator.memberId,
    uploadedBy: priya,
    retentionDueAt: null,
    tombstonedAt: null,
  };
  const mockDocument: components["schemas"]["Document"] = {
    id: "42",
    title: "SOC 2 Type II Report",
    classification: "confidential",
    ownerMemberId: operator.memberId,
    owner: priya,
    createdAt: "2026-12-01T09:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: priya,
    versionCount: 2,
    currentVersion: mockVersion,
  };
  const mockLimits: components["schemas"]["DocumentLimits"] = {
    maxBytes: 8 * 1024 * 1024,
    contentTypes: ["application/pdf"],
  };

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        limits: mockLimits,
        documents: [mockDocument],
        total: 1,
        nextBefore: null,
      } satisfies components["schemas"]["DocumentPage"],
    }),
  );
  await page.route(/\/api\/documents\/42(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        limits: mockLimits,
        document: mockDocument,
        versions: [mockVersion],
        nextBefore: null,
      } satisfies components["schemas"]["DocumentDetail"],
    }),
  );
  await page.route("**/api/trust-center/documents", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const sent = route.request().postDataJSON() as { allowUnstamped?: boolean };
    publishRequests.push(sent);
    // The auditor locked this PDF, so it cannot carry the line that names its requester.
    if (!sent.allowUnstamped) return route.fulfill({ status: 422, json: { error: "pdf_encrypted" } });
    overview = makeOverview({ documents: [publishedDoc] });
    return route.fulfill({ status: 201, json: { access: operator, document: publishedDoc } });
  });

  await page.goto("/trust-center?section=documents");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Publish document" });
  await expect(drawer).toBeVisible();
  const submitButton = drawer.getByRole("button", { name: "Publish document", exact: true });
  await expect(submitButton).toBeDisabled();

  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  await page.getByRole("option", { name: "SOC 2 Type II Report" }).click();
  await expect(drawer.getByRole("combobox", { name: "Version", exact: true })).toContainText("Version 2");

  await drawer.getByRole("textbox", { name: "Public title" }).fill("SOC 2 Type II Report (2026)");
  await drawer.getByLabel(/^Public summary/i).fill("Independent auditor report covering the 2026 observation period.");

  // Cancel with unsaved input asks before discarding.
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(discard).toBeHidden();
  await expect(drawer).toBeVisible();

  // Submitting a non-public document opens confirmation naming the underlying internal document,
  // version, and filename even when a custom Public title is entered; Cancel sends no request.
  await submitButton.click();
  const disclosureConfirm = page.getByRole("alertdialog", { name: /Publish/i });
  await expect(disclosureConfirm).toBeVisible();
  await expect(disclosureConfirm).toContainText("SOC 2 Type II Report");
  await expect(disclosureConfirm).toContainText("Version 2");
  await expect(disclosureConfirm).toContainText("soc2-type-ii-2026.pdf");
  await expect(disclosureConfirm).toContainText("SOC 2 Type II Report (2026)");
  expect(publishRequests).toHaveLength(0);
  await disclosureConfirm.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(disclosureConfirm).toBeHidden();
  await expect(drawer).toBeVisible();
  expect(publishRequests).toHaveLength(0);

  // Confirming disclosure sends confirmNonPublicDisclosure: true. A locked PDF is shared as uploaded only after a
  // second question; declining it keeps the drawer, which says why nothing was published.
  await submitButton.click();
  await disclosureConfirm.getByRole("button", { name: "Publish on request", exact: true }).click();
  const unstamped = page.getByRole("alertdialog", { name: "Share this PDF without the requester's name?" });
  await unstamped.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(unstamped).toBeHidden();
  await expect(drawer.getByRole("alert")).toContainText("This PDF is encrypted");
  expect(publishRequests).toHaveLength(1);
  await submitButton.click();
  await disclosureConfirm.getByRole("button", { name: "Publish on request", exact: true }).click();
  await unstamped.getByRole("button", { name: "Share as uploaded", exact: true }).click();
  await expect(drawer).toBeHidden();
  await expect(notifications(page)).toContainText("Document published");

  expect(publishRequests).toHaveLength(3);
  expect(publishRequests[1]).not.toHaveProperty("allowUnstamped");
  expect(publishRequests[2]).toMatchObject({
    allowUnstamped: true,
    workspaceId: "northwind",
    memberId: "priya-shah",
    documentId: "42",
    version: 2,
    publicTitle: "SOC 2 Type II Report (2026)",
    publicSummary: "Independent auditor report covering the 2026 observation period.",
    access: "on_request",
    confirmNonPublicDisclosure: true,
  });

  // Saved record opens in the peek and stays in the URL.
  await expect(page).toHaveURL(new RegExp(`/trust-center\\?section=documents&document=${publishedDoc.id}$`));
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

  // Opening a document shared on request to everyone asks for the same confirmation first.
  const updates: unknown[] = [];
  overview = makeOverview({ documents: [{ ...publishedDoc, access: "on_request" }] });
  await page.route(`**/api/trust-center/documents/${publishedDoc.id}`, (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    updates.push(route.request().postDataJSON());
    overview = makeOverview({ documents: [publishedDoc] });
    return route.fulfill({ json: { access: operator, document: publishedDoc } });
  });
  await page.goto("/trust-center?section=documents");
  await page.getByRole("button", { name: `Actions for ${publishedDoc.publicTitle}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit details", exact: true }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit published document" });
  await editDialog.getByRole("radio", { name: "Anyone" }).check();
  await editDialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(disclosureConfirm).toContainText("soc2-type-ii-2026.pdf");
  expect(updates).toHaveLength(0);
  await disclosureConfirm.getByRole("button", { name: "Publish publicly", exact: true }).click();
  await expect(editDialog).toBeHidden();
  expect(updates).toEqual([expect.objectContaining({ access: "public", confirmNonPublicDisclosure: true })]);
});

test("keeps what was typed and shows the newer version when the publication changed while its PDF was checked", async ({ page }) => {
  let overview = makeOverview({
    documents: [{ ...publishedDoc, documentVersion: 1, fileName: "soc2-type-ii-2025.pdf" }],
  });
  const newer = { ...publishedDoc, publicTitle: "SOC 2 Type II Report (autumn 2026)", updatedAt: "2026-12-06T10:00:00Z", updatedBy: priya };
  const typedSummary = "Covers the platform, the API and the support process.";
  const putRequests: unknown[] = [];
  await signedInAs(page, operator);
  let releaseRead = () => {};
  let read = Promise.resolve();
  await page.route(/\/api\/trust-center(?:\?|$)/, async (route) => {
    await read;
    await route.fulfill({ json: overview });
  });
  await page.route(`**/api/trust-center/documents/${publishedDoc.id}`, (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    putRequests.push(route.request().postDataJSON());
    if (putRequests.length > 1) return route.fulfill({ json: { access: operator, document: { ...newer, publicSummary: typedSummary, access: "on_request" } } });
    // Another operator published version 2 under a new title while the server checked version 1's PDF.
    overview = makeOverview({ documents: [newer] });
    read = new Promise((resolve) => { releaseRead = resolve; });
    return route.fulfill({ status: 409, json: { error: "document_changed" } });
  });

  await page.goto("/trust-center?section=documents");
  await page.getByRole("button", { name: `Actions for ${publishedDoc.publicTitle}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit details", exact: true }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit published document" });
  const summary = editDialog.getByRole("textbox", { name: /^Public summary/ });
  await summary.fill(typedSummary);
  await editDialog.getByRole("radio", { name: "On request" }).check();
  const reading = page.waitForRequest((request) => request.method() === "GET" && /\/api\/trust-center(?:\?|$)/.test(request.url()));
  await editDialog.getByRole("button", { name: "Save changes", exact: true }).click();

  // Text typed before the newer version has been read would be lost, so the form stays locked until then.
  await reading;
  await expect(summary).toBeDisabled();
  releaseRead();
  await expect(editDialog.getByRole("region", { name: "The record changed since you opened it" })).toContainText(newer.publicTitle);
  await expect(summary).toHaveValue(typedSummary);
  await editDialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(editDialog).toBeHidden();
  expect(putRequests).toEqual([
    {
      workspaceId: "northwind",
      memberId: "priya-shah",
      publicTitle: publishedDoc.publicTitle,
      publicSummary: typedSummary,
      access: "on_request",
      expectedUpdatedAt: publishedDoc.publishedAt,
    },
    {
      workspaceId: "northwind",
      memberId: "priya-shah",
      publicTitle: newer.publicTitle,
      publicSummary: typedSummary,
      access: "on_request",
      expectedUpdatedAt: newer.updatedAt,
    },
  ]);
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
    await expect(page.getByRole("button", { name: "Publish document", exact: true }), access.memberId).toHaveCount(0);
    expect(trustCenterReads, access.memberId).toBe(0);
  }
});
