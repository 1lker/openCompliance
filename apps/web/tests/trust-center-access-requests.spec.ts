import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { TrustCenterAccessRequest, TrustCenterDocument, TrustCenterOverview } from "../src/trust-center/types";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type PublicTrustCenter = components["schemas"]["PublicTrustCenter"];
type PublicAccessGrant = components["schemas"]["PublicAccessGrant"];

const SLUG = "northwind";
const PUBLIC_DOC_ID = "0123456789abcdef0123456789abcdef";
const PRIVATE_DOC_ID = "11223344556677889900aabbccddeeff";
const TOKEN = "ab".repeat(32);
const NDA_TEXT = "The recipient keeps every shared document confidential and uses it only to assess Northwind as a supplier.";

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
  ],
};

const priya = person("priya-shah", "Priya Shah");

function publicPage(): PublicTrustCenter {
  return {
    slug: SLUG,
    title: "Northwind Trust Center",
    summary: "Security documentation for Northwind customers.",
    updatedAt: "2026-12-06T12:00:00Z",
    documents: [
      {
        id: PUBLIC_DOC_ID,
        title: "ISO 27001 certificate",
        summary: null,
        fileName: "iso-27001.pdf",
        contentType: "application/pdf",
        sizeBytes: 2048,
        publishedAt: "2026-12-05T10:00:00Z",
        access: "public",
        downloadPath: `/api/public/trust-center/${SLUG}/documents/${PUBLIC_DOC_ID}/download`,
      },
      {
        id: PRIVATE_DOC_ID,
        title: "SOC 2 Type II report",
        summary: "Independent auditor report for 2026.",
        fileName: "soc2-type-ii-2026.pdf",
        contentType: "application/pdf",
        sizeBytes: 245760,
        publishedAt: "2026-12-05T10:00:00Z",
        access: "on_request",
        downloadPath: null,
      },
    ],
    subprocessorsEnabled: false,
    subprocessors: [],
    frameworks: [{ name: "SOC 2", status: null, certificate: null }, { name: "ISO/IEC 27001:2022", status: null, certificate: null }],
    ndaRequired: true,
    brandAccent: null,
    faviconUrl: null,
    faqs: [],
    contactEmail: null,
    privacyUrl: null,
    links: [],
  };
}

function grant(accepted: boolean): PublicAccessGrant {
  const downloadPath = `/api/public/trust-center/${SLUG}/access/${TOKEN}/documents/${PRIVATE_DOC_ID}/download`;
  return {
    slug: SLUG,
    title: "Northwind Trust Center",
    requesterName: "Dana Example",
    organisation: "Example Buyer Ltd",
    expiresAt: "2027-01-13T12:00:00Z",
    ndaText: NDA_TEXT,
    ndaVersion: 1,
    ndaAcceptedAt: accepted ? "2026-12-14T12:30:00Z" : null,
    ndaRecordPath: accepted ? `/api/public/trust-center/${SLUG}/access/${TOKEN}/nda-record` : null,
    documents: [
      {
        id: PRIVATE_DOC_ID,
        title: "SOC 2 Type II report",
        summary: "Independent auditor report for 2026.",
        fileName: "soc2-type-ii-2026.pdf",
        contentType: "application/pdf",
        sizeBytes: 245760,
        downloadPath: accepted ? downloadPath : null,
      },
    ],
  };
}

const onRequestDoc: TrustCenterDocument = {
  id: PRIVATE_DOC_ID,
  documentId: "42",
  documentTitle: "SOC 2 Type II Report",
  documentVersion: 2,
  fileName: "soc2-type-ii-2026.pdf",
  contentType: "application/pdf",
  sizeBytes: 245760,
  digest: `sha256:${"ab".repeat(32)}`,
  publicTitle: "SOC 2 Type II report",
  publicSummary: null,
  status: "published",
  publishedAt: "2026-12-05T10:00:00Z",
  publishedBy: priya,
  withdrawnAt: null,
  withdrawnBy: null,
  access: "on_request",
  downloadCount: 0,
};

function pendingRequest(): TrustCenterAccessRequest {
  return {
    id: "c".repeat(32),
    requesterName: "Dana Example",
    requesterEmail: "dana@example.test",
    organisation: "Example Buyer Ltd",
    purpose: "Vendor security review",
    status: "pending",
    requestedAt: "2026-12-14T09:00:00Z",
    decidedAt: null,
    decidedBy: null,
    autoApprovedDomain: null,
    declineReason: null,
    expiresAt: null,
    linkIssuedAt: null,
    ndaVersion: null,
    ndaAcceptedAt: null,
    ndaAcceptedName: null,
    ndaExemptMatch: null,
    ndaRecordAvailable: false,
    revokedAt: null,
    revokedBy: null,
    documents: [
      { id: PRIVATE_DOC_ID, title: "SOC 2 Type II report", documentVersion: 2, published: true, downloadCount: 0, lastDownloadedAt: null },
    ],
    downloadCount: 0,
    lastDownloadedAt: null,
  };
}

function overview(): TrustCenterOverview {
  return {
    access: operator,
    documentStorageAvailable: true,
    settings: {
      slug: SLUG,
      title: "Northwind Trust Center",
      summary: null,
      subprocessorsEnabled: false,
      updatedAt: null,
      updatedBy: null,
      publicUrl: `https://compliance.example.test/trust/${SLUG}`,
      frameworksEnabled: true,
      ndaText: NDA_TEXT,
      ndaVersion: 1,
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
    documents: [onRequestDoc],
    publishedCount: 1,
    withdrawnCount: 0,
    subprocessors: [],
    frameworks: [{ packId: "7", origin: "shipped", framework: "aicpa-soc2-security", name: "SOC 2", status: null, certificateId: null }],
    pendingRequestCount: 1,
    emailAvailable: false,
  };
}

async function signedInAs(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

test("visitor asks for a document shared on request and sees the frameworks in use", async ({ page }) => {
  const requests: unknown[] = [];
  await page.route(`**/api/public/trust-center/${SLUG}`, (route) => route.fulfill({ json: publicPage() }));
  await page.route(`**/api/public/trust-center/${SLUG}/access-requests`, (route) => {
    requests.push(route.request().postDataJSON());
    return route.fulfill({ status: 202, json: { received: true } });
  });

  await page.goto(`/trust/${SLUG}`);
  const frameworks = page.getByRole("region", { name: "Frameworks", exact: true });
  await expect(frameworks).toContainText("SOC 2");
  await expect(frameworks).toContainText("ISO/IEC 27001:2022");

  await expect(page.getByRole("link", { name: /ISO 27001 certificate/ })).toHaveAttribute(
    "href",
    `/api/public/trust-center/${SLUG}/documents/${PUBLIC_DOC_ID}/download`,
  );
  await expect(page.getByRole("link", { name: /SOC 2 Type II report/ })).toHaveCount(0);

  await page.getByRole("button", { name: "Request access to SOC 2 Type II report", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Request access" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("checkbox", { name: /SOC 2 Type II report/ })).toBeChecked();

  await dialog.getByRole("button", { name: "Send request", exact: true }).click();
  await expect(dialog).toContainText("Enter your name.");
  expect(requests).toHaveLength(0);

  await dialog.getByRole("textbox", { name: /^Full name/ }).fill("Dana Example");
  await dialog.getByRole("textbox", { name: /^Work email/ }).fill("dana@example.test");
  await dialog.getByRole("textbox", { name: /^Company/ }).fill("Example Buyer Ltd");
  await dialog.getByRole("textbox", { name: /^Why you need them/ }).fill("Vendor security review");
  await dialog.getByRole("button", { name: "Send request", exact: true }).click();

  await expect(dialog).toBeHidden();
  await expect(notifications(page)).toContainText("Request sent");
  expect(requests).toEqual([
    {
      name: "Dana Example",
      email: "dana@example.test",
      organisation: "Example Buyer Ltd",
      purpose: "Vendor security review",
      documentIds: [PRIVATE_DOC_ID],
    },
  ]);
});

test("access link asks for the agreement before documents open, then serves them", async ({ page }) => {
  const accepts: unknown[] = [];
  let accepted = false;
  await page.route(`**/api/public/trust-center/${SLUG}/access/${TOKEN}`, (route) => route.fulfill({ json: grant(accepted) }));
  await page.route(`**/api/public/trust-center/${SLUG}/access/${TOKEN}/accept`, (route) => {
    accepts.push(route.request().postDataJSON());
    accepted = true;
    return route.fulfill({ json: grant(true) });
  });

  await page.goto(`/trust/${SLUG}/access/${TOKEN}`);
  const agreement = page.getByRole("region", { name: "Confidentiality agreement", exact: true });
  await expect(agreement).toContainText(NDA_TEXT);
  await expect(page.getByRole("link", { name: /SOC 2 Type II report/ })).toHaveCount(0);

  await agreement.getByRole("button", { name: "Accept and continue", exact: true }).click();
  await expect(agreement).toContainText("Type your full name to sign.");
  expect(accepts).toHaveLength(0);

  await agreement.getByRole("textbox", { name: /^Full name/ }).fill("Dana Example");
  await agreement.getByRole("checkbox", { name: "I have read and accept this agreement" }).check();
  await agreement.getByRole("button", { name: "Accept and continue", exact: true }).click();

  await expect(page.getByRole("link", { name: /SOC 2 Type II report/ })).toHaveAttribute(
    "href",
    `/api/public/trust-center/${SLUG}/access/${TOKEN}/documents/${PRIVATE_DOC_ID}/download`,
  );
  expect(accepts).toEqual([{ name: "Dana Example", ndaVersion: 1 }]);
});

test("revoked and expired access links say so without showing documents", async ({ page }) => {
  let refusal = { status: 410, json: { error: "trust_center_access_revoked" } };
  await page.route(`**/api/public/trust-center/${SLUG}/access/${TOKEN}`, (route) => route.fulfill(refusal));

  await page.goto(`/trust/${SLUG}/access/${TOKEN}`);
  await expect(page.getByRole("heading", { name: "This link was turned off" })).toBeVisible();

  refusal = { status: 410, json: { error: "trust_center_access_expired" } };
  await page.reload();
  await expect(page.getByRole("heading", { name: "This link has expired" })).toBeVisible();

  refusal = { status: 404, json: { error: "not_found" } };
  await page.reload();
  await expect(page.getByRole("heading", { name: "Link not found" })).toBeVisible();
});

test("operator approves a request, sees the one-time link, and declines another", async ({ page }) => {
  await signedInAs(page, operator);
  let requests = [pendingRequest(), { ...pendingRequest(), id: "d".repeat(32), requesterName: "Sam Sample", requesterEmail: "sam@example.test" }];
  const decisions: { path: string; body: unknown }[] = [];
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview() }));
  await page.route(/\/api\/trust-center\/access-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, requests, pendingCount: requests.filter((r) => r.status === "pending").length } }));
  await page.route(/\/api\/trust-center\/access-requests\/[^/]+\/(approve|decline)$/, (route) => {
    const url = new URL(route.request().url());
    const [, , , , id, action] = url.pathname.split("/");
    decisions.push({ path: `${id}/${action}`, body: route.request().postDataJSON() });
    const current = requests.find((r) => r.id === id)!;
    const updated: TrustCenterAccessRequest = action === "approve"
      ? { ...current, status: "approved", decidedAt: "2026-12-14T12:00:00Z", decidedBy: priya, expiresAt: "2027-01-13T12:00:00Z", linkIssuedAt: "2026-12-14T12:00:00Z", ndaVersion: 1 }
      : { ...current, status: "declined", decidedAt: "2026-12-14T12:00:00Z", decidedBy: priya };
    requests = requests.map((r) => (r.id === id ? updated : r));
    return route.fulfill({
      json: action === "approve"
        ? { access: operator, request: updated, accessUrl: `https://compliance.example.test/trust/${SLUG}/access/${TOKEN}` }
        : { access: operator, request: updated },
    });
  });

  await page.goto("/trust-center");
  const section = page.getByRole("region", { name: "Access requests", exact: true });
  await expect(section).toContainText("2 waiting");
  await expect(section).toContainText("Dana Example, Example Buyer Ltd");

  await section.getByRole("button", { name: "Approve request from Dana Example", exact: true }).click();
  const approve = page.getByRole("dialog", { name: "Approve access for Dana Example?" });
  await expect(approve.getByRole("textbox", { name: /^Days the link stays open/ })).toHaveValue("30");
  await approve.getByRole("textbox", { name: /^Days the link stays open/ }).fill("14");
  await approve.getByRole("button", { name: "Approve and create link", exact: true }).click();

  const linkDialog = page.getByRole("alertdialog", { name: "Access link for Dana Example" });
  await expect(linkDialog).toBeVisible();
  await expect(linkDialog.getByRole("group", { name: "Access link" })).toHaveText(
    `https://compliance.example.test/trust/${SLUG}/access/${TOKEN}`,
  );
  const done = linkDialog.getByRole("button", { name: "Done", exact: true });
  await expect(done).toBeDisabled();
  await linkDialog.getByRole("checkbox", { name: "I copied or sent this link" }).check();
  await done.click();
  await expect(linkDialog).toBeHidden();
  expect(decisions[0]).toEqual({ path: `${"c".repeat(32)}/approve`, body: { workspaceId: "northwind", memberId: "priya-shah", days: 14 } });

  await section.getByRole("button", { name: "More actions for Sam Sample", exact: true }).click();
  await page.getByRole("menuitem", { name: "Decline", exact: true }).click();
  const decline = page.getByRole("dialog", { name: "Decline the request from Sam Sample?" });
  await decline.getByRole("button", { name: "Decline request", exact: true }).click();
  await expect(decline).toBeHidden();
  await expect(notifications(page)).toContainText("Request declined");
  expect(decisions[1]).toEqual({ path: `${"d".repeat(32)}/decline`, body: { workspaceId: "northwind", memberId: "priya-shah" } });
  await expect(section).toContainText("Access open");
});

test("approving a requester whose domain is on the skip list shows the agreement was skipped", async ({ page }) => {
  await signedInAs(page, operator);
  const base = overview();
  const withSkipList: TrustCenterOverview = { ...base, settings: { ...base.settings, ndaExempt: ["example.test"] } };
  let requests = [pendingRequest()];
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: withSkipList }));
  await page.route(/\/api\/trust-center\/access-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, requests, pendingCount: requests.filter((r) => r.status === "pending").length } }));
  await page.route(/\/api\/trust-center\/access-requests\/[^/]+\/approve$/, (route) => {
    // The server finds dana@example.test under example.test, so the grant asks for no agreement.
    const approved: TrustCenterAccessRequest = {
      ...requests[0]!,
      status: "approved",
      decidedAt: "2026-12-14T12:00:00Z",
      decidedBy: priya,
      expiresAt: "2027-01-13T12:00:00Z",
      linkIssuedAt: "2026-12-14T12:00:00Z",
      ndaVersion: null,
      ndaExemptMatch: "example.test",
    };
    requests = [approved];
    return route.fulfill({
      json: { access: operator, request: approved, accessUrl: `https://compliance.example.test/trust/${SLUG}/access/${TOKEN}` },
    });
  });

  await page.goto("/trust-center");
  const section = page.getByRole("region", { name: "Access requests", exact: true });
  await section.getByRole("button", { name: "Approve request from Dana Example", exact: true }).click();
  await page.getByRole("dialog", { name: "Approve access for Dana Example?" })
    .getByRole("button", { name: "Approve and create link", exact: true }).click();
  const linkDialog = page.getByRole("alertdialog", { name: "Access link for Dana Example" });
  await linkDialog.getByRole("checkbox", { name: "I copied or sent this link" }).check();
  await linkDialog.getByRole("button", { name: "Done", exact: true }).click();
  await expect(linkDialog).toBeHidden();

  await expect(section).toContainText("Access open");
  await expect(section).toContainText("Agreement skipped for example.test");
  await expect(section).not.toContainText("Agreement not accepted yet");
  await expect(section.getByRole("link", { name: /Download the agreement/ })).toHaveCount(0);
});
