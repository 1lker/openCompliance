import { expect, test, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import {
  TRUST_CENTER_SUMMARY_MAX_CHARS,
  TRUST_CENTER_TITLE_MAX_CHARS,
  type PublicSubprocessor,
  type TrustCenterDocument,
  type TrustCenterOverview,
  type TrustCenterSettings,
  type UpdateTrustCenterSettingsBody,
} from "../src/trust-center/types";
import { person } from "./support/people";
import { refusedSave } from "./support/refusedSave";
import { expectOneToastOnly, notifications } from "./support/toast";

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
const omar = person("omar-haddad", "Omar Haddad");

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
  downloadCount: 0,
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
  access: "public",
  downloadCount: 0,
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
      publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
      title: "Trust Center",
      summary: null,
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
      faviconUrl: null,
      faqs: [],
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

function statusTab(page: Page, name: "All" | "Published" | "Withdrawn") {
  return page.getByRole("navigation", { name: "Document status" }).getByRole("link", { name, exact: true });
}

async function signedInAs(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

async function openNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await navigationToggle(page).click();
  return page.getByRole("dialog", { name: "Navigation", exact: true });
}

test("shows empty Trust Center state with link to public page and disabled subprocessor list", async ({ page }) => {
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
  // The server names the public address: here the Trust Center site's own origin.
  const expectedFullUrl = "https://trust.northwind.test/";
  const overview = makeOverview();
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({
    json: { ...overview, settings: { ...overview.settings, publicUrl: expectedFullUrl } },
  }));

  await page.goto("/trust-center");
  await expect(page.getByRole("heading", { name: "Trust Center", exact: true, level: 1 })).toBeVisible();
  const publicLink = page.getByRole("link", { name: expectedFullUrl, exact: true });
  await expect(publicLink).toHaveAttribute("href", expectedFullUrl);
  await expect(publicLink).toHaveAttribute("target", "_blank");
  await expect(publicLink).toHaveAttribute("rel", /noopener/);
  await page.getByRole("button", { name: "Copy link", exact: true }).click();
  await expect.poll(() =>
    page.evaluate(() => (window as unknown as { __copiedTrustCenterLinks?: string[] }).__copiedTrustCenterLinks ?? []),
  ).toEqual([expectedFullUrl]);

  await expect(page.getByRole("button", { name: "Publish document", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "More Trust Center actions", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No documents published yet", exact: true })).toBeVisible();
  await expect(
    page.getByRole("region", { name: "Subprocessor list", exact: true }).getByRole("button", { name: "Turn on", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "Open Vendors", exact: true })).toHaveAttribute("href", "/vendors");
});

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
    publishRequests.push(route.request().postDataJSON());
    overview = makeOverview({ documents: [publishedDoc] });
    return route.fulfill({ status: 201, json: { access: operator, document: publishedDoc } });
  });

  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Publish document" });
  await expect(drawer).toBeVisible();
  const submitButton = drawer.getByRole("button", { name: "Publish document", exact: true });
  await expect(submitButton).toBeDisabled();

  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  await page.getByRole("option", { name: "SOC 2 Type II Report" }).click();
  await expect(drawer.getByRole("combobox", { name: "Version", exact: true })).toContainText("Version 2");

  await drawer.getByLabel("Public title").fill("SOC 2 Type II Report (2026)");
  await drawer.getByLabel("Public summary").fill("Independent auditor report covering the 2026 observation period.");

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

  // Confirming disclosure sends confirmNonPublicDisclosure: true and publishes.
  await submitButton.click();
  await disclosureConfirm.getByRole("button", { name: "Publish publicly", exact: true }).click();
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
    confirmNonPublicDisclosure: true,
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

test("blocks publishing while the selected document's versions are loading or fail to load, and publishes once loaded", async ({ page }) => {
  let overview = makeOverview();
  const publishRequests: unknown[] = [];

  const draftVersion: components["schemas"]["DocumentVersion"] = {
    version: 2,
    fileName: "soc2-type-ii-2026-draft.pdf",
    contentType: "application/pdf",
    sizeBytes: 245760,
    digest: publishedDoc.digest,
    uploadedAt: "2026-12-05T09:00:00Z",
    uploadedByMemberId: operator.memberId,
    uploadedBy: priya,
    retentionDueAt: null,
    tombstonedAt: null,
  };
  const approvedVersion: components["schemas"]["DocumentVersion"] = {
    version: 1,
    fileName: "soc2-type-ii-2026-approved.pdf",
    contentType: "application/pdf",
    sizeBytes: 210000,
    digest: `sha256:${"ef".repeat(32)}`,
    uploadedAt: "2026-12-01T09:00:00Z",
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
    currentVersion: draftVersion,
  };
  const mockLimits: components["schemas"]["DocumentLimits"] = {
    maxBytes: 8 * 1024 * 1024,
    contentTypes: ["application/pdf"],
  };

  let versionReads = 0;
  let markVersionsRequested!: () => void;
  const versionsRequested = new Promise<void>((resolve) => {
    markVersionsRequested = resolve;
  });
  let releasePendingVersions!: () => void;
  const pendingVersionsGate = new Promise<void>((resolve) => {
    releasePendingVersions = resolve;
  });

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
  await page.route(/\/api\/documents\/42(?:\?|$)/, async (route) => {
    versionReads += 1;
    if (versionReads === 1) {
      markVersionsRequested();
      await pendingVersionsGate;
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        limits: mockLimits,
        document: mockDocument,
        versions: [draftVersion, approvedVersion],
        nextBefore: null,
      } satisfies components["schemas"]["DocumentDetail"],
    });
  });
  await page.route("**/api/trust-center/documents", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    publishRequests.push(route.request().postDataJSON());
    const publishedApproved: TrustCenterDocument = {
      ...publishedDoc,
      documentVersion: 1,
      fileName: approvedVersion.fileName,
      sizeBytes: approvedVersion.sizeBytes,
      digest: approvedVersion.digest,
    };
    overview = makeOverview({ documents: [publishedApproved] });
    return route.fulfill({ status: 201, json: { access: operator, document: publishedApproved } });
  });

  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Publish document" });
  await expect(drawer).toBeVisible();

  const submitButton = drawer.getByRole("button", { name: "Publish document", exact: true });
  try {
    await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
    await page.getByRole("option", { name: "SOC 2 Type II Report" }).click();
    await versionsRequested;

    // While GET /api/documents/42 is still loading, submission is blocked via button and form submit.
    await expect(drawer.getByRole("combobox", { name: "Version", exact: true })).toBeDisabled();
    await expect(submitButton).toBeDisabled();
    await drawer.getByLabel("Public title").press("Enter");
    expect(publishRequests).toHaveLength(0);

    // Once GET /api/documents/42 fails with 500, the error banner appears and submission stays blocked.
    releasePendingVersions();
    const versionError = drawer.getByRole("heading", { name: "Could not load document versions", exact: true });
    await expect(versionError).toBeVisible();
    await expect(submitButton).toBeDisabled();
    await drawer.getByLabel("Public title").press("Enter");
    expect(publishRequests).toHaveLength(0);

    // Retrying loads versions so the operator can choose the approved Version 1 and publish explicitly.
    await drawer.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(versionError).toHaveCount(0);
    const versionCombobox = drawer.getByRole("combobox", { name: "Version", exact: true });
    await expect(versionCombobox).toBeEnabled();
    await expect(versionCombobox).toContainText("Version 2");

    await versionCombobox.click();
    await page.getByRole("option", { name: /Version 1,/ }).click();
    await expect(versionCombobox).toContainText("Version 1");
    await expect(submitButton).toBeEnabled();

    await submitButton.click();
    await page.getByRole("alertdialog").getByRole("button", { name: "Publish publicly", exact: true }).click();
    await expect(drawer).toBeHidden();
    await expect(notifications(page)).toContainText("Document published");
    expect(publishRequests).toHaveLength(1);
    expect(publishRequests[0]).toMatchObject({
      workspaceId: "northwind",
      memberId: "priya-shah",
      documentId: "42",
      version: 1,
      confirmNonPublicDisclosure: true,
    });
  } finally {
    releasePendingVersions();
  }
});

test("a refused publish keeps the drawer with what was typed, and the retry after signing in again publishes it", async ({ page }) => {
  let overview = makeOverview();
  const version: components["schemas"]["DocumentVersion"] = {
    version: 2, fileName: "soc2-type-ii-2026.pdf", contentType: "application/pdf", sizeBytes: 245760,
    digest: publishedDoc.digest, uploadedAt: "2026-12-04T09:00:00Z", uploadedByMemberId: operator.memberId, uploadedBy: priya,
    retentionDueAt: null, tombstonedAt: null,
  };
  const document: components["schemas"]["Document"] = {
    id: "42", title: "SOC 2 Type II Report", classification: "internal", ownerMemberId: operator.memberId, owner: priya,
    createdAt: "2026-12-01T09:00:00Z", createdByMemberId: operator.memberId, createdBy: priya, versionCount: 2,
    currentVersion: version,
  };
  const limits: components["schemas"]["DocumentLimits"] = { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf"] };
  await signedInAs(page, operator);
  const refusal = await refusedSave(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, limits, documents: [document], total: 1, nextBefore: null,
  } satisfies components["schemas"]["DocumentPage"] }));
  await page.route(/\/api\/documents\/42(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, limits, document, versions: [version], nextBefore: null,
  } satisfies components["schemas"]["DocumentDetail"] }));
  await page.route("**/api/trust-center/documents", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    return refusal.answer(route, () => {
      overview = makeOverview({ documents: [publishedDoc] });
      return route.fulfill({ status: 201, json: { access: operator, document: publishedDoc } });
    });
  });

  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Publish document" });
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  await page.getByRole("option", { name: "SOC 2 Type II Report" }).click();
  await expect(drawer.getByRole("combobox", { name: "Version", exact: true })).toContainText("Version 2");
  const title = drawer.getByLabel("Public title");
  await title.fill(publishedDoc.publicTitle);

  await refusal.run({
    drawer,
    submit: async () => {
      await drawer.getByRole("button", { name: "Publish document", exact: true }).click();
      await page.getByRole("alertdialog", { name: /publicly\?$/ }).getByRole("button", { name: "Publish publicly", exact: true }).click();
    },
    expectKept: async () => {
      await expect(title).toHaveValue(publishedDoc.publicTitle);
      await expect(drawer.getByRole("combobox", { name: "Version", exact: true })).toContainText("Version 2");
    },
  });
  expect(refusal.bodies.at(-1)).toMatchObject({
    documentId: "42", version: 2, publicTitle: publishedDoc.publicTitle, confirmNonPublicDisclosure: true,
  });
  await expect(page.getByRole("dialog", { name: publishedDoc.publicTitle })).toBeVisible();
});

test("a refused read behind a drawer that holds a refused publish withdraws the Trust Center", async ({ page }) => {
  const overview = makeOverview();
  let readsRefused = false;
  const version: components["schemas"]["DocumentVersion"] = {
    version: 2, fileName: "soc2-type-ii-2026.pdf", contentType: "application/pdf", sizeBytes: 245760,
    digest: publishedDoc.digest, uploadedAt: "2026-12-04T09:00:00Z", uploadedByMemberId: operator.memberId, uploadedBy: priya,
    retentionDueAt: null, tombstonedAt: null,
  };
  const document: components["schemas"]["Document"] = {
    id: "42", title: "SOC 2 Type II Report", classification: "internal", ownerMemberId: operator.memberId, owner: priya,
    createdAt: "2026-12-01T09:00:00Z", createdByMemberId: operator.memberId, createdBy: priya, versionCount: 2,
    currentVersion: version,
  };
  const limits: components["schemas"]["DocumentLimits"] = { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf"] };
  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => readsRefused
    ? route.fulfill({ status: 403, json: { error: "role_not_allowed" } })
    : route.fulfill({ json: overview }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, limits, documents: [document], total: 1, nextBefore: null,
  } satisfies components["schemas"]["DocumentPage"] }));
  await page.route(/\/api\/documents\/42(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, limits, document, versions: [version], nextBefore: null,
  } satisfies components["schemas"]["DocumentDetail"] }));
  await page.route("**/api/trust-center/documents", (route) => route.request().method() === "POST"
    ? route.fulfill({ status: 403, json: { error: "role_not_allowed" } })
    : route.fallback());

  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Publish document" });
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  await page.getByRole("option", { name: "SOC 2 Type II Report" }).click();
  await drawer.getByLabel("Public title").fill(publishedDoc.publicTitle);
  await drawer.getByRole("button", { name: "Publish document", exact: true }).click();
  await page.getByRole("alertdialog", { name: /publicly\?$/ }).getByRole("button", { name: "Publish publicly", exact: true }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "permission" })).toBeVisible();

  // The Trust Center is read again (the tab came back) and that read is refused: only a save is held, so it goes.
  readsRefused = true;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect(drawer).toBeHidden();
  await expect(page.getByText(publishedDoc.publicTitle)).toHaveCount(0);
});

test("requires disclosure confirmation before sending publish requests for internal and restricted documents", async ({ page }) => {
  const publishRequests: unknown[] = [];
  let overview = makeOverview();
  const limits: components["schemas"]["DocumentLimits"] = {
    maxBytes: 8 * 1024 * 1024,
    contentTypes: ["application/pdf"],
  };
  const makeMockDoc = (id: string, title: string, classification: components["schemas"]["Classification"]): components["schemas"]["Document"] => ({
    id,
    title,
    classification,
    ownerMemberId: operator.memberId,
    owner: priya,
    createdAt: "2026-12-08T10:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: priya,
    versionCount: 1,
    currentVersion: {
      version: 1,
      fileName: `${classification}.pdf`,
      contentType: "application/pdf",
      sizeBytes: 1024,
      digest: publishedDoc.digest,
      uploadedAt: "2026-12-08T10:00:00Z",
      uploadedByMemberId: operator.memberId,
      uploadedBy: priya,
      retentionDueAt: null,
      tombstonedAt: null,
    },
  });
  const docs = [
    makeMockDoc("51", "Access review register", "internal"),
    makeMockDoc("52", "Incident postmortem", "restricted"),
  ];

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        limits,
        documents: docs,
        total: docs.length,
        nextBefore: null,
      } satisfies components["schemas"]["DocumentPage"],
    }),
  );
  for (const doc of docs) {
    await page.route(new RegExp(`/api/documents/${doc.id}(?:\\?|$)`), (route) =>
      route.fulfill({
        json: {
          access: operator,
          limits,
          document: doc,
          versions: [doc.currentVersion],
          nextBefore: null,
        } satisfies components["schemas"]["DocumentDetail"],
      }),
    );
  }
  await page.route("**/api/trust-center/documents", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as { documentId: string };
    publishRequests.push(body);
    const chosen = docs.find((d) => d.id === body.documentId)!;
    const created: TrustCenterDocument = {
      ...publishedDoc,
      id: `pub-${chosen.id}`,
      documentId: chosen.id,
      documentTitle: chosen.title,
      documentVersion: 1,
      publicTitle: chosen.title,
      publicSummary: null,
    };
    overview = makeOverview({ documents: [...overview.documents, created] });
    return route.fulfill({ status: 201, json: { access: operator, document: created } });
  });

  await page.goto("/trust-center");
  const drawer = page.getByRole("dialog", { name: "Publish document" });
  const submitButton = drawer.getByRole("button", { name: "Publish document", exact: true });
  const confirmDialog = page.getByRole("alertdialog", { name: /Publish/i });

  for (const [index, doc] of docs.entries()) {
    await page.getByRole("button", { name: "Publish document", exact: true }).click();
    await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
    await page.getByRole("option", { name: new RegExp(doc.title) }).click();
    await expect(submitButton).toBeEnabled();

    // Cancel sends nothing.
    await submitButton.click();
    await expect(confirmDialog).toBeVisible();
    expect(publishRequests).toHaveLength(index);
    await confirmDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(confirmDialog).toBeHidden();
    expect(publishRequests).toHaveLength(index);

    // Confirm sends confirmNonPublicDisclosure: true.
    await submitButton.click();
    await confirmDialog.getByRole("button", { name: "Publish publicly", exact: true }).click();
    await expect(drawer).toBeHidden();
    expect(publishRequests).toHaveLength(index + 1);
    expect(publishRequests[index]).toMatchObject({
      documentId: doc.id,
      confirmNonPublicDisclosure: true,
    });
    await page.keyboard.press("Escape");
  }
});

test("opens and closes document peek and persists status filter in the URL", async ({ page }) => {
  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({ json: makeOverview({ documents: [publishedDoc, withdrawnDoc] }) }),
  );

  await page.goto("/trust-center");
  const table = page.getByRole("table", { name: "Trust Center documents" });
  const publishedRow = table.getByRole("row").filter({ hasText: publishedDoc.publicTitle });
  const withdrawnRow = table.getByRole("row").filter({ hasText: withdrawnDoc.publicTitle });
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();
  await expect(table.getByRole("link", { name: withdrawnDoc.publicTitle })).toBeVisible();
  await expect(publishedRow.locator(`time[datetime="${publishedDoc.publishedAt}"]`)).toBeVisible();
  await expect(withdrawnRow.locator(`time[datetime="${withdrawnDoc.publishedAt}"]`)).toBeVisible();

  // Filter to withdrawn and confirm URL preserves filter across reload.
  await statusTab(page, "Withdrawn").click();
  await expect(page).toHaveURL("/trust-center?status=withdrawn");
  await expect(table.getByRole("link", { name: withdrawnDoc.publicTitle })).toBeVisible();
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toHaveCount(0);

  await page.reload();
  await expect(page).toHaveURL("/trust-center?status=withdrawn");
  await expect(table.getByRole("link", { name: withdrawnDoc.publicTitle })).toBeVisible();
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toHaveCount(0);

  // Filter to published and confirm only published documents remain.
  await statusTab(page, "Published").click();
  await expect(page).toHaveURL("/trust-center?status=published");
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();
  await expect(table.getByRole("link", { name: withdrawnDoc.publicTitle })).toHaveCount(0);

  // Switch back to All, open peek, reload, and close peek.
  await statusTab(page, "All").click();
  await expect(page).toHaveURL("/trust-center");
  await table.getByRole("link", { name: publishedDoc.publicTitle }).click();
  await expect(page).toHaveURL(`/trust-center?document=${publishedDoc.id}`);
  const peek = page.getByRole("dialog", { name: publishedDoc.publicTitle });
  await expect(peek).toBeVisible();
  await expect(peek.locator(`time[datetime="${publishedDoc.publishedAt}"]`).first()).toBeVisible();

  await page.reload();
  await expect(peek).toBeVisible();
  await expect(peek.locator(`time[datetime="${publishedDoc.publishedAt}"]`).first()).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  await expect(page).toHaveURL("/trust-center");
});

test(
  "the documents count stays at the right edge when large text moves it under the status tabs",
  // The test sets the width and the text size itself, so the project's width does not matter; WebKit lays the row out on its own.
  { tag: "@webkit" },
  async ({ page }) => {
    await signedInAs(page, operator);
    await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
      route.fulfill({ json: makeOverview({ documents: [publishedDoc, withdrawnDoc] }) }),
    );

    // Doubling the root font size widens the tabs and the count but leaves the 40rem breakpoint at its default-size
    // width, so at 640 px the page keeps its wide layout with the row too narrow for both on one line.
    await page.setViewportSize({ width: 640, height: 900 });
    await page.goto("/trust-center");
    await page.addStyleTag({ content: "html { font-size: 200%; }" });
    const table = page.getByRole("table", { name: "Trust Center documents" });
    await expect(table).toBeVisible();
    const tabs = page.getByRole("navigation", { name: "Document status" });
    const row = tabs.locator("xpath=..");
    const count = page.getByText("2 documents", { exact: true });

    await expect.poll(async () => {
      const [tabsBox, countBox] = [await tabs.boundingBox(), await count.boundingBox()];
      return countBox!.y >= tabsBox!.y + tabsBox!.height;
    }).toBe(true);
    const [rowBox, countBox] = [(await row.boundingBox())!, (await count.boundingBox())!];
    // Under the tabs, it still ends at the row's right edge, as it does beside them; it is a count, not a filter.
    expect(Math.abs(countBox.x + countBox.width - (rowBox.x + rowBox.width))).toBeLessThanOrEqual(1);
    expect(countBox.x).toBeGreaterThan(rowBox.x + rowBox.width / 2);
  },
);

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
      access: "public",
      downloadCount: 0,
    };
    overview = makeOverview({ documents: [withdrawn] });
    return route.fulfill({ status: 200, json: { access: operator, document: withdrawn } });
  });

  await page.goto("/trust-center");
  const table = page.getByRole("table", { name: "Trust Center documents" });
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();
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

  // Withdraw action is removed from the row menu and status filters reflect the withdrawn state.
  await page.getByRole("button", { name: `Actions for ${publishedDoc.publicTitle}`, exact: true }).click();
  const viewDetailsItem = page.getByRole("menuitem", { name: "View details", exact: true });
  await expect(viewDetailsItem).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Withdraw document", exact: true })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(viewDetailsItem).toBeHidden();

  await statusTab(page, "Withdrawn").click();
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();
  await statusTab(page, "Published").click();
  await expect(table.getByRole("link", { name: publishedDoc.publicTitle })).toHaveCount(0);
});

test("keeps focus inside the open document peek when cancelling or confirming withdrawal from the peek", async ({ page }) => {
  let overview = makeOverview({ documents: [publishedDoc] });
  let withdrawAttempts = 0;

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(`**/api/trust-center/documents/${publishedDoc.id}/withdraw`, (route) => {
    withdrawAttempts += 1;
    const withdrawn: TrustCenterDocument = {
      ...publishedDoc,
      status: "withdrawn",
      withdrawnAt: "2026-12-06T12:00:00Z",
      withdrawnBy: priya,
      access: "public",
      downloadCount: 0,
    };
    overview = makeOverview({ documents: [withdrawn] });
    return route.fulfill({ status: 200, json: { access: operator, document: withdrawn } });
  });

  await page.goto("/trust-center");
  await page.getByRole("table", { name: "Trust Center documents" }).getByRole("link", { name: publishedDoc.publicTitle }).click();

  const peek = page.getByRole("dialog", { name: publishedDoc.publicTitle });
  await expect(peek).toBeVisible();
  await expect(peek.locator(`time[datetime="${publishedDoc.publishedAt}"]`).first()).toBeVisible();
  await expect(peek.getByRole("link", { name: "Download public copy", exact: true })).toBeVisible();
  await expect(peek.locator('time[datetime="2026-12-06T12:00:00Z"]')).toHaveCount(0);

  // Launch withdrawal from the peek footer menu, then cancel -> focus returns to the peek footer menu.
  const peekMenu = peek.getByRole("button", { name: `More actions for ${publishedDoc.publicTitle}`, exact: true });
  await peekMenu.click();
  await page.getByRole("menuitem", { name: "Withdraw document", exact: true }).click();

  const dialog = page.getByRole("alertdialog", { name: `Withdraw ${publishedDoc.publicTitle}?` });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(peek).toBeVisible();
  expect(withdrawAttempts).toBe(0);
  await expect(peekMenu).toBeFocused();

  // Confirm withdrawal from the peek footer menu -> footer menu disappears and focus stays inside the open peek.
  await peekMenu.click();
  await page.getByRole("menuitem", { name: "Withdraw document", exact: true }).click();
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Withdraw document", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(notifications(page)).toContainText("Document withdrawn");
  await expect(peek).toBeVisible();
  await expect(peek.locator('time[datetime="2026-12-06T12:00:00Z"]').first()).toBeVisible();
  await expect(peek.getByRole("link", { name: "Download public copy", exact: true })).toHaveCount(0);
  await expect(peekMenu).toHaveCount(0);
  await expect(peek.getByRole("heading", { name: publishedDoc.publicTitle, level: 2 })).toBeFocused();
  expect(await peek.evaluate((node) => node.contains(document.activeElement))).toBe(true);
});

test("toggles the read-only subprocessor list on and off with confirm dialog", async ({ page }) => {
  let settings: TrustCenterSettings = {
    slug: operator.workspaceId,
    publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
    title: "Trust Center",
    summary: null,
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
    faviconUrl: null,
    faqs: [],
    customDomain: null,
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

test("edits Trust Center heading and summary from its section dialog with validation and persistence", async ({ page }) => {
  let settings: TrustCenterSettings = {
    slug: operator.workspaceId,
    publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
    title: "Trust Center",
    summary: null,
    subprocessorsEnabled: true,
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
    faviconUrl: null,
    faqs: [],
    customDomain: null,
  };
  let failFirstServerUpdate = true;
  const updates: UpdateTrustCenterSettingsBody[] = [];

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({ json: makeOverview({ settings }) }),
  );
  await page.route("**/api/trust-center/settings", (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    const body = route.request().postDataJSON() as UpdateTrustCenterSettingsBody;
    updates.push(body);
    if (failFirstServerUpdate) {
      failFirstServerUpdate = false;
      return route.fulfill({ status: 400, json: { error: "invalid_request" } });
    }
    settings = {
      ...settings,
      subprocessorsEnabled: body.subprocessorsEnabled,
      title: body.title ?? settings.title,
      summary: body.summary === undefined ? settings.summary : body.summary,
      updatedAt: "2026-12-06T13:00:00Z",
      updatedBy: priya,
    };
    return route.fulfill({ status: 200, json: { access: operator, settings } });
  });
  await page.route(`**/api/public/trust-center/${operator.workspaceId}`, (route) =>
    route.fulfill({
      status: 200,
      json: {
        slug: settings.slug,
        title: settings.title,
        summary: settings.summary,
        updatedAt: settings.updatedAt,
        documents: [],
        subprocessorsEnabled: settings.subprocessorsEnabled,
        subprocessors: [],
        frameworks: [],
        ndaRequired: false,
        brandAccent: null,
        faviconUrl: null,
        faqs: [],
        contactEmail: null,
        privacyUrl: null,
        links: [],
      } satisfies components["schemas"]["PublicTrustCenter"],
    }),
  );

  await page.goto("/trust-center");
  const publicDetails = page.getByRole("region", { name: "Public page", exact: true });
  const editButton = publicDetails.getByRole("button", { name: "Edit", exact: true });
  await expect(publicDetails).toContainText("Trust Center");

  // Open from the section action, confirm pre-populated defaults, and dismiss with Escape without writing.
  await editButton.click();
  const dialog = page.getByRole("dialog", { name: "Edit public page" });
  await expect(dialog).toBeVisible();
  const headingInput = dialog.getByRole("textbox", { name: /^Public heading/ });
  const summaryInput = dialog.getByRole("textbox", { name: /^Public summary/ });
  const saveButton = dialog.getByRole("button", { name: "Save changes", exact: true });
  await expect(headingInput).toHaveValue("Trust Center");
  await expect(summaryInput).toHaveValue("");
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(editButton).toBeFocused();
  expect(updates).toHaveLength(0);

  // Client validation blocks blank heading, over-length heading, and over-length summary inside the dialog.
  await editButton.click();
  await expect(dialog).toBeVisible();

  await headingInput.fill("   ");
  await saveButton.click();
  await expect(dialog).toBeVisible();
  await expect(headingInput).toHaveAttribute("aria-invalid", "true");
  await expect(headingInput).toBeFocused();
  await expect(dialog.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  expect(updates).toHaveLength(0);

  await headingInput.fill("a".repeat(TRUST_CENTER_TITLE_MAX_CHARS + 1));
  await saveButton.click();
  await expect(headingInput).toHaveAttribute("aria-invalid", "true");
  await expect(headingInput).toBeFocused();
  expect(updates).toHaveLength(0);

  const nextHeading = "Northwind Security Center";
  const nextSummary = "Independent assurance reports.\nUpdated quarterly.";
  await headingInput.fill(nextHeading);
  await summaryInput.fill("b".repeat(TRUST_CENTER_SUMMARY_MAX_CHARS + 1));
  await saveButton.click();
  await expect(headingInput).not.toHaveAttribute("aria-invalid", "true");
  await expect(summaryInput).toHaveAttribute("aria-invalid", "true");
  await expect(summaryInput).toBeFocused();
  await expect(dialog.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  expect(updates).toHaveLength(0);

  // Server validation failure (400) keeps the dialog open with user input intact and shows an alert inside it.
  await summaryInput.fill(nextSummary);
  await saveButton.click();
  await expect(dialog).toBeVisible();
  await expect(dialog.locator("form").getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(headingInput).toHaveValue(nextHeading);
  await expect(summaryInput).toHaveValue(nextSummary);
  expect(updates).toHaveLength(1);

  // Saving succeeds, preserves subprocessorsEnabled, updates /trust-center, and persists across reload.
  await saveButton.click();
  await expect(dialog).toBeHidden();
  await expect(editButton).toBeFocused();
  await expectOneToastOnly(page);
  expect(updates).toHaveLength(2);
  expect(updates[1]).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    subprocessorsEnabled: true,
    title: nextHeading,
    summary: nextSummary,
    brandAccent: null,
  });

  await expect(page.getByRole("heading", { name: "Trust Center", exact: true, level: 1 })).toBeVisible();
  await expect(publicDetails).toContainText(nextHeading);
  await expect(publicDetails).toContainText("Independent assurance reports.");
  await expect(publicDetails).toContainText("Updated quarterly.");

  await page.reload();
  await expect(publicDetails).toContainText(nextHeading);
  await expect(publicDetails).toContainText("Independent assurance reports.");

  await page.goto(`/trust/${operator.workspaceId}`);
  await expect(page.getByRole("heading", { name: nextHeading, exact: true, level: 1 })).toBeVisible();
  const publicMain = page.getByRole("main");
  await expect(publicMain).toContainText("Independent assurance reports.");
  await expect(publicMain).toContainText("Updated quarterly.");
  await expect(publicMain.getByRole("region", { name: "Overview" })).toHaveCount(0);

  // Clearing the summary sends summary: null and persists on both /trust-center and the public page.
  await page.goto("/trust-center");
  await editButton.click();
  await expect(dialog).toBeVisible();
  await expect(headingInput).toHaveValue(nextHeading);
  await expect(summaryInput).toHaveValue(nextSummary);

  await summaryInput.fill("   ");
  await saveButton.click();
  await expect(dialog).toBeHidden();
  await expect(editButton).toBeFocused();
  expect(updates).toHaveLength(3);
  expect(updates[2]).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    subprocessorsEnabled: true,
    title: nextHeading,
    summary: null,
    brandAccent: null,
  });
  await expect(publicDetails).toContainText(nextHeading);
  await expect(publicDetails).not.toContainText("Independent assurance reports.");

  await page.reload();
  await expect(publicDetails).toContainText(nextHeading);
  await expect(publicDetails).not.toContainText("Independent assurance reports.");

  await page.goto(`/trust/${operator.workspaceId}`);
  await expect(page.getByRole("heading", { name: nextHeading, exact: true, level: 1 })).toBeVisible();
  await expect(page.getByRole("main")).not.toContainText("Independent assurance reports.");
});

test("edits published document details and publishes a newer version in place without withdrawal", async ({ page }) => {
  let currentDoc: TrustCenterDocument = {
    ...publishedDoc,
    documentVersion: 1,
    fileName: "soc2-type-ii-2025.pdf",
  };
  let overview = makeOverview({ documents: [currentDoc] });
  const putRequests: unknown[] = [];

  const v1: components["schemas"]["DocumentVersion"] = {
    version: 1,
    fileName: "soc2-type-ii-2025.pdf",
    contentType: "application/pdf",
    sizeBytes: 210000,
    digest: publishedDoc.digest,
    uploadedAt: "2025-12-01T09:00:00Z",
    uploadedByMemberId: operator.memberId,
    uploadedBy: priya,
    retentionDueAt: null,
    tombstonedAt: null,
  };
  const v2: components["schemas"]["DocumentVersion"] = {
    version: 2,
    fileName: "soc2-type-ii-2026.pdf",
    contentType: "application/pdf",
    sizeBytes: 245760,
    digest: `sha256:${"ef".repeat(32)}`,
    uploadedAt: "2026-12-04T09:00:00Z",
    uploadedByMemberId: operator.memberId,
    uploadedBy: priya,
    retentionDueAt: null,
    tombstonedAt: null,
  };
  const mockDocument: components["schemas"]["Document"] = {
    id: currentDoc.documentId,
    title: currentDoc.documentTitle,
    classification: "confidential",
    ownerMemberId: operator.memberId,
    owner: priya,
    createdAt: "2025-12-01T09:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: priya,
    versionCount: 2,
    currentVersion: v2,
  };
  const mockLimits: components["schemas"]["DocumentLimits"] = {
    maxBytes: 8 * 1024 * 1024,
    contentTypes: ["application/pdf"],
  };

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(new RegExp(`/api/documents/${currentDoc.documentId}(?:\\?|$)`), (route) =>
    route.fulfill({
      json: {
        access: operator,
        limits: mockLimits,
        document: mockDocument,
        versions: [v2, v1],
        nextBefore: null,
      } satisfies components["schemas"]["DocumentDetail"],
    }),
  );
  await page.route(`**/api/trust-center/documents/${currentDoc.id}`, (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    const body = route.request().postDataJSON() as {
      publicTitle?: string;
      publicSummary?: string | null;
      version?: number;
      confirmNonPublicDisclosure?: boolean;
    };
    putRequests.push(body);
    currentDoc = {
      ...currentDoc,
      ...(body.publicTitle !== undefined ? { publicTitle: body.publicTitle } : {}),
      ...(body.publicSummary !== undefined ? { publicSummary: body.publicSummary } : {}),
      ...(body.version === 2 ? { documentVersion: 2, fileName: v2.fileName, sizeBytes: v2.sizeBytes, digest: v2.digest } : {}),
    };
    overview = makeOverview({ documents: [currentDoc] });
    return route.fulfill({ status: 200, json: { access: operator, document: currentDoc } });
  });

  await page.goto("/trust-center");

  // 1. Edit public title and summary in place via row menu.
  await page.getByRole("button", { name: `Actions for ${currentDoc.publicTitle}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit details", exact: true }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit published document" });
  await expect(editDialog).toBeVisible();
  await editDialog.getByRole("textbox", { name: /^Public title/ }).fill("SOC 2 Type II Report (Refreshed)");
  await editDialog.getByRole("textbox", { name: /^Public summary/ }).fill("Updated annual attestation.");
  await editDialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(editDialog).toBeHidden();
  await expect(notifications(page)).toContainText("Published document updated");
  expect(putRequests[0]).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    publicTitle: "SOC 2 Type II Report (Refreshed)",
    publicSummary: "Updated annual attestation.",
  });

  // 2. Publish newer version in place from row menu; non-public document requires disclosure confirm naming real file.
  await page.getByRole("button", { name: "Actions for SOC 2 Type II Report (Refreshed)", exact: true }).click();
  await page.getByRole("menuitem", { name: "Publish newer version", exact: true }).click();
  const versionDialog = page.getByRole("dialog", { name: "Publish newer version" });
  await expect(versionDialog).toBeVisible();
  await expect(versionDialog.getByRole("combobox", { name: "Version", exact: true })).toContainText("Version 2");
  await versionDialog.getByRole("button", { name: "Publish version", exact: true }).click();

  const confirmDialog = page.getByRole("alertdialog", { name: /Publish Confidential document publicly/i });
  await expect(confirmDialog).toBeVisible();
  await expect(confirmDialog).toContainText("SOC 2 Type II Report");
  await expect(confirmDialog).toContainText("Version 2");
  await expect(confirmDialog).toContainText("soc2-type-ii-2026.pdf");
  expect(putRequests).toHaveLength(1);

  await confirmDialog.getByRole("button", { name: "Publish publicly", exact: true }).click();
  await expect(versionDialog).toBeHidden();
  await expect(notifications(page)).toContainText("Document version updated");
  expect(putRequests[1]).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    version: 2,
    confirmNonPublicDisclosure: true,
  });
  await expect(page.getByRole("table", { name: "Trust Center documents" })).toContainText("soc2-type-ii-2026.pdf");
});

test("closes the edit dialog and shows the current list when the publication changed while its PDF was checked", async ({ page }) => {
  let overview = makeOverview({
    documents: [{ ...publishedDoc, documentVersion: 1, fileName: "soc2-type-ii-2025.pdf" }],
  });
  const putRequests: unknown[] = [];
  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(`**/api/trust-center/documents/${publishedDoc.id}`, (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    putRequests.push(route.request().postDataJSON());
    // Another operator published version 2 while the server checked version 1's PDF.
    overview = makeOverview({ documents: [publishedDoc] });
    return route.fulfill({ status: 409, json: { error: "document_changed" } });
  });

  await page.goto("/trust-center");
  await page.getByRole("button", { name: `Actions for ${publishedDoc.publicTitle}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit details", exact: true }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit published document" });
  await editDialog.getByRole("radio", { name: "On request" }).check();
  await editDialog.getByRole("button", { name: "Save changes", exact: true }).click();

  await expect(editDialog).toBeHidden();
  await expect(page.getByRole("table", { name: "Trust Center documents" })).toContainText("soc2-type-ii-2026.pdf");
  expect(putRequests).toEqual([
    {
      workspaceId: "northwind",
      memberId: "priya-shah",
      publicTitle: publishedDoc.publicTitle,
      publicSummary: publishedDoc.publicSummary,
      access: "on_request",
    },
  ]);
});

test("shows original publisher and last updater in the admin table and peek, including when withdrawn", async ({ page }) => {
  const updatedPublishedDoc: TrustCenterDocument = {
    ...publishedDoc,
    id: "11112222333344445555666677778888",
    publicTitle: "SOC 2 Type II Report (v2)",
    publishedAt: "2026-12-01T10:00:00Z",
    publishedBy: priya,
    updatedAt: "2026-12-05T14:00:00Z",
    updatedBy: omar,
  };
  const updatedWithdrawnDoc: TrustCenterDocument = {
    ...withdrawnDoc,
    id: "99998888777766665555444433332222",
    publicTitle: "Penetration test summary (Updated & Withdrawn)",
    publishedAt: "2026-11-01T08:30:00Z",
    publishedBy: priya,
    updatedAt: "2026-11-15T11:20:00Z",
    updatedBy: omar,
    withdrawnAt: "2026-12-02T14:15:00Z",
    withdrawnBy: priya,
    access: "public",
    downloadCount: 0,
  };
  const uneditedPublishedDoc: TrustCenterDocument = {
    ...publishedDoc,
    id: "aaaa1111bbbb2222cccc3333dddd4444",
    publicTitle: "ISO 27001 Certificate (Unedited)",
    publishedAt: "2026-12-01T10:00:00Z",
    publishedBy: priya,
    updatedAt: null,
    updatedBy: null,
  };

  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({
      json: makeOverview({ documents: [updatedPublishedDoc, uneditedPublishedDoc, updatedWithdrawnDoc] }),
    }),
  );

  await page.goto("/trust-center");
  const table = page.getByRole("table", { name: "Trust Center documents" });

  // Rows show the published date; who published and who updated it are read in the peek.
  const updatedRow = table.getByRole("row").filter({ hasText: updatedPublishedDoc.publicTitle });
  await expect(updatedRow.locator(`time[datetime="${updatedPublishedDoc.publishedAt}"]`)).toBeVisible();
  await expect(updatedRow).not.toContainText("Omar Haddad");

  // Published peek shows both original publisher and updater with timestamp, plus fingerprint in Details.
  await table.getByRole("link", { name: updatedPublishedDoc.publicTitle }).click();
  const updatedPeek = page.getByRole("dialog", { name: updatedPublishedDoc.publicTitle });
  await expect(updatedPeek).toBeVisible();
  await expect(updatedPeek).toContainText("Published by");
  await expect(updatedPeek).toContainText("Priya Shah");
  await expect(updatedPeek).toContainText("Updated by");
  await expect(updatedPeek).toContainText("Omar Haddad");
  await expect(updatedPeek.locator(`time[datetime="${updatedPublishedDoc.publishedAt}"]`)).toBeVisible();
  await expect(updatedPeek.locator(`time[datetime="${updatedPublishedDoc.updatedAt}"]`)).toBeVisible();
  await expect(updatedPeek.getByRole("button", { name: "Copy document fingerprint", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(updatedPeek).toBeHidden();

  // Unedited peek omits Updated by.
  await table.getByRole("link", { name: uneditedPublishedDoc.publicTitle }).click();
  const uneditedPeek = page.getByRole("dialog", { name: uneditedPublishedDoc.publicTitle });
  await expect(uneditedPeek).toBeVisible();
  await expect(uneditedPeek).toContainText("Published by");
  await expect(uneditedPeek).not.toContainText("Updated by");
  await page.keyboard.press("Escape");
  await expect(uneditedPeek).toBeHidden();

  // Updated + withdrawn peek shows Published by, Updated by, and Withdrawn by with timestamps, plus fingerprint.
  await table.getByRole("link", { name: updatedWithdrawnDoc.publicTitle }).click();
  const withdrawnPeek = page.getByRole("dialog", { name: updatedWithdrawnDoc.publicTitle });
  await expect(withdrawnPeek).toBeVisible();
  await expect(withdrawnPeek).toContainText("Published by");
  await expect(withdrawnPeek).toContainText("Updated by");
  await expect(withdrawnPeek).toContainText("Withdrawn by");
  await expect(withdrawnPeek).toContainText("Priya Shah");
  await expect(withdrawnPeek).toContainText("Omar Haddad");
  await expect(withdrawnPeek.locator(`time[datetime="${updatedWithdrawnDoc.publishedAt}"]`)).toBeVisible();
  await expect(withdrawnPeek.locator(`time[datetime="${updatedWithdrawnDoc.updatedAt}"]`)).toBeVisible();
  await expect(withdrawnPeek.locator(`time[datetime="${updatedWithdrawnDoc.withdrawnAt}"]`).first()).toBeVisible();
  await expect(withdrawnPeek.getByRole("button", { name: "Copy document fingerprint", exact: true })).toBeVisible();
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
  const main = page.getByRole("main");
  const loadErrorHeading = main.getByRole("heading", { name: "Could not load Trust Center", exact: true });
  await expect(loadErrorHeading).toBeVisible();

  failReads = false;
  await main.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();
  await expect(loadErrorHeading).toHaveCount(0);

  // Trigger a background invalidation refresh failure while keeping loaded rows visible.
  failReads = true;
  await page.getByRole("region", { name: "Subprocessor list", exact: true }).getByRole("button", { name: "Turn on", exact: true }).click();
  const refreshWarningHeading = main.getByRole("heading", { name: "Trust Center could not be refreshed", exact: true });
  await expect(refreshWarningHeading).toBeVisible();
  await expect(page.getByRole("link", { name: publishedDoc.publicTitle })).toBeVisible();

  failReads = false;
  await main.getByRole("status").filter({ hasText: "Trust Center could not be refreshed" }).getByRole("button", { name: "Retry", exact: true }).click();
  await expect(refreshWarningHeading).toHaveCount(0);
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
  await expect(page.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", /\/docs\/evidence-documents\.md$/);
  await expect(page.getByRole("link", { name: "Open Workspace settings", exact: true })).toHaveCount(0);
});

test("navigates to Trust Center from the workspace navigation and opens a document peek", async ({ page }) => {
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

  // Desktop (>= 1024 px): rail navigation and document peek.
  await page.goto("/my-work");
  await (await openNavigation(page)).getByRole("link", { name: "Trust Center", exact: true }).click();
  await expect(page).toHaveURL("/trust-center");
  await expect(page.getByRole("heading", { name: "Trust Center", exact: true, level: 1 })).toBeVisible();

  const table = page.getByRole("table", { name: "Trust Center documents" });
  const documentLink = table.getByRole("link", { name: publishedDoc.publicTitle });
  await expect(documentLink).toBeVisible();

  await documentLink.click();
  const peek = page.getByRole("dialog", { name: publishedDoc.publicTitle });
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();

  // Narrow (< 640 px): mobile navigation dialog closes on click, stacked narrowColumns render, and peek exposes Close/More actions.
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/my-work");
  await (await openNavigation(page)).getByRole("link", { name: "Trust Center", exact: true }).click();
  await expect(page).toHaveURL("/trust-center");
  await expect(page.getByRole("dialog", { name: "Navigation", exact: true })).toBeHidden();
  await expect(table.getByRole("columnheader")).toHaveCount(1);
  await expect(page.getByRole("table", { name: "Subprocessors" }).getByRole("columnheader")).toHaveCount(1);
  await expect(table.locator(`time[datetime="${publishedDoc.publishedAt}"]`)).toBeVisible();

  await documentLink.click();
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("button", { name: "Close", exact: true })).toBeVisible();
  await expect(peek.getByRole("button", { name: `More actions for ${publishedDoc.publicTitle}`, exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
});

test("shows error with Retry instead of an empty match message when publish drawer search fails, and handles 401, 403, 404, and scope mismatch", async ({ page }) => {
  const otherWorkspaceOperator: WorkspaceAccess = { ...operator, workspaceId: "other-workspace" };
  let activeSession: WorkspaceAccess = operator;
  const mockVersion: components["schemas"]["DocumentVersion"] = {
    version: 2,
    fileName: "soc2-type-ii-2026.pdf",
    contentType: "application/pdf",
    sizeBytes: 245760,
    digest: publishedDoc.digest,
    uploadedAt: "2026-12-05T09:00:00Z",
    uploadedByMemberId: operator.memberId,
    uploadedBy: priya,
    retentionDueAt: null,
    tombstonedAt: null,
  };
  const initialDoc: components["schemas"]["Document"] = {
    id: "41",
    title: "Access Control Policy",
    classification: "internal",
    ownerMemberId: operator.memberId,
    owner: priya,
    createdAt: "2026-12-01T09:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: priya,
    versionCount: 1,
    currentVersion: mockVersion,
  };
  const searchedDoc: components["schemas"]["Document"] = {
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

  // 1. Server 500 on Typeahead search shows PageFailure with Retry, never "No evidence documents match.",
  //    and recovers when Retry is clicked.
  let initialDocsMode: "ok" | "fail-404" = "ok";
  let versionsMode: "ok" | "fail-404" = "ok";
  let searchMode: "ok" | "fail-500" | "fail-401" | "fail-403" | "wrong-scope" = "fail-500";
  let sessionReads = 0;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: activeSession });
  });
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({
      json: makeOverview({
        access: activeSession,
        settings: {
          slug: activeSession.workspaceId,
          publicUrl: `http://127.0.0.1:3000/trust/${activeSession.workspaceId}`,
          title: "Trust Center",
          summary: null,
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
          faviconUrl: null,
          faqs: [],
          customDomain: null,
        },
      }),
    }),
  );
  await page.route(/\/api\/documents\/41(?:\?|$)/, (route) => {
    if (versionsMode === "fail-404") {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({
      json: {
        access: activeSession,
        limits: mockLimits,
        document: initialDoc,
        versions: [mockVersion],
        nextBefore: null,
      } satisfies components["schemas"]["DocumentDetail"],
    });
  });
  await page.route(/\/api\/documents(?:\?|$)/, (route) => {
    const search = new URL(route.request().url()).searchParams.get("search") ?? "";
    if (search === "") {
      if (initialDocsMode === "fail-404") {
        return route.fulfill({ status: 404, json: { error: "not_found" } });
      }
      return route.fulfill({
        json: {
          access: activeSession,
          limits: mockLimits,
          documents: [initialDoc],
          total: 1,
          nextBefore: null,
        } satisfies components["schemas"]["DocumentPage"],
      });
    }
    if (searchMode === "fail-500") {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    if (searchMode === "fail-401") {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    if (searchMode === "fail-403") {
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    if (searchMode === "wrong-scope") {
      return route.fulfill({
        json: {
          access: otherWorkspaceOperator,
          limits: mockLimits,
          documents: [searchedDoc],
          total: 1,
          nextBefore: null,
        } satisfies components["schemas"]["DocumentPage"],
      });
    }
    return route.fulfill({
      json: {
        access: activeSession,
        limits: mockLimits,
        documents: [searchedDoc],
        total: 1,
        nextBefore: null,
      } satisfies components["schemas"]["DocumentPage"],
    });
  });

  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Publish document" });
  await expect(drawer).toBeVisible();

  const combobox = drawer.getByRole("combobox", { name: "Evidence document", exact: true });
  await combobox.click();
  await expect(page.getByRole("option", { name: "Access Control Policy" })).toBeVisible();

  await combobox.fill("SOC");
  const errorAlert = drawer.getByRole("alert").filter({ hasText: "Could not search Evidence documents" });
  await expect(errorAlert).toBeVisible();
  await expect(page.getByText("No evidence documents match.")).toHaveCount(0);
  await expect(page.getByRole("option")).toHaveCount(0);

  searchMode = "ok";
  await drawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("option", { name: "SOC 2 Type II Report" })).toBeVisible();
  await expect(errorAlert).toHaveCount(0);

  // 2. Scope mismatch (foreign workspace in response access) discards the foreign result and triggers
  //    session re-verification without showing "No evidence documents match." or the foreign document.
  searchMode = "wrong-scope";
  const priorSessionReads = sessionReads;
  await combobox.fill("Foreign");
  await expect.poll(() => sessionReads).toBeGreaterThan(priorSessionReads);
  await expect(page.getByRole("option", { name: "SOC 2 Type II Report" })).toHaveCount(0);
  await expect(page.getByText("No evidence documents match.")).toHaveCount(0);

  // 3. 404 on initial documents query with unchanged session shows PageFailure with Retry (never an empty Typeahead)
  //    and recovers when Retry succeeds.
  await page.goto("/trust-center");
  initialDocsMode = "fail-404";
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  await expect(drawer).toBeVisible();
  const initialDocsAlert = drawer.getByRole("alert").filter({ hasText: "Could not load Evidence documents" });
  await expect(initialDocsAlert).toBeVisible();
  await expect(drawer.getByRole("combobox", { name: "Evidence document", exact: true })).toHaveCount(0);

  initialDocsMode = "ok";
  await drawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(initialDocsAlert).toHaveCount(0);
  await expect(drawer.getByRole("combobox", { name: "Evidence document", exact: true })).toBeVisible();

  // 4. 404 on versions query with unchanged session shows PageFailure with Retry (never "no uploaded versions")
  //    and recovers when Retry succeeds.
  versionsMode = "fail-404";
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  await page.getByRole("option", { name: "Access Control Policy" }).click();
  const versionsAlert = drawer.getByRole("alert").filter({ hasText: "Could not load document versions" });
  await expect(versionsAlert).toBeVisible();
  await expect(drawer.getByText("This document has no uploaded versions to publish.")).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Publish document", exact: true })).toBeDisabled();

  versionsMode = "ok";
  await drawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(versionsAlert).toHaveCount(0);
  await expect(drawer.getByRole("combobox", { name: "Version", exact: true })).toContainText("Version 2");

  // 5. 404 on versions query caused by a workspace scope change triggers onAccessChange and transitions scope.
  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  await expect(drawer).toBeVisible();
  versionsMode = "fail-404";
  activeSession = otherWorkspaceOperator;
  const beforeVersionScopeReads = sessionReads;
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  await page.getByRole("option", { name: "Access Control Policy" }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(beforeVersionScopeReads);
  await expect(page.getByRole("link", { name: /\/trust\/other-workspace$/ })).toBeVisible();
  await expect(page.getByText("This document has no uploaded versions to publish.")).toHaveCount(0);

  // 6. 404 on initial documents query caused by a workspace scope change triggers onAccessChange and transitions scope.
  activeSession = operator;
  initialDocsMode = "ok";
  versionsMode = "ok";
  await page.goto("/trust-center");
  await expect(page.getByRole("link", { name: /\/trust\/northwind$/ })).toBeVisible();
  initialDocsMode = "fail-404";
  activeSession = otherWorkspaceOperator;
  const beforeInitialScopeReads = sessionReads;
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(beforeInitialScopeReads);
  await expect(page.getByRole("link", { name: /\/trust\/other-workspace$/ })).toBeVisible();

  // 7. 403 during search routes through the app's refusal path.
  activeSession = operator;
  initialDocsMode = "ok";
  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  await expect(drawer).toBeVisible();
  searchMode = "fail-403";
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).fill("Revoked");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByText("No evidence documents match.")).toHaveCount(0);

  // 8. 401 during search routes through the app's session-expiry sign-in path.
  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  await expect(drawer).toBeVisible();
  searchMode = "fail-401";
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).click();
  await drawer.getByRole("combobox", { name: "Evidence document", exact: true }).fill("Expired");
  await expect(page.getByRole("heading", { name: "Sign in to manage the Trust Center", exact: true })).toBeVisible();
  await expect(page.getByText("No evidence documents match.")).toHaveCount(0);
});

test("document row actions appear on hover and keyboard focus on wide screens and stay shown on a phone", { tag: ["@narrow"] }, async ({ page }) => {
  await signedInAs(page, operator);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: makeOverview({ documents: [publishedDoc] }) }));

  await page.goto("/trust-center");
  const table = page.getByRole("table", { name: "Trust Center documents" });
  const titleLink = table.getByRole("link", { name: publishedDoc.publicTitle });
  const menuButton = table.getByRole("button", { name: `Actions for ${publishedDoc.publicTitle}`, exact: true });
  await expect(titleLink).toBeVisible();
  const menuOpacity = () => menuButton.evaluate((button) =>
    getComputedStyle(button.closest(".oc-row-hover-actions") ?? button).opacity);

  await page.mouse.move(1, 1);
  if ((page.viewportSize()?.width ?? 1440) < 640) {
    await expect.poll(menuOpacity).toBe("1");
    return;
  }

  await expect.poll(menuOpacity).toBe("0");
  await table.getByRole("row").filter({ hasText: publishedDoc.publicTitle }).hover();
  await expect.poll(menuOpacity).toBe("1");
  await page.mouse.move(1, 1);
  await expect.poll(menuOpacity).toBe("0");

  await titleLink.focus();
  await expect.poll(menuOpacity).toBe("1");
  await page.keyboard.press("Tab");
  await expect(menuButton).toBeFocused();
  await expect.poll(menuOpacity).toBe("1");
});
