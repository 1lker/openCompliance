import { expect, test, type BrowserContext, type Route } from "@playwright/test";
import type { components } from "../src/generated/schema";

type PublicTrustCenter = components["schemas"]["PublicTrustCenter"];
type PublicTrustCenterDocument = components["schemas"]["PublicTrustCenterDocument"];
type PublicSubprocessor = components["schemas"]["PublicSubprocessor"];
type ProcessingRole = components["schemas"]["ProcessingRole"];
type VendorStatus = components["schemas"]["VendorStatus"];

interface StoredPublication {
  id: string;
  title: string;
  summary: string | null;
  fileName: string;
  contentType: string;
  bytes: Buffer;
  publishedAt: string;
  withdrawnAt: string | null;
  /** Internal attribution fields that must never appear on the public Trust Center. */
  publishedBy?: { id: string; displayName: string };
  updatedBy?: { id: string; displayName: string } | null;
  updatedAt?: string | null;
}

interface StoredVendor {
  id: string;
  name: string;
  processingRole: ProcessingRole;
  status: VendorStatus;
  /** Internal fields that must never appear in the public Trust Center response. */
  ownerMemberId: string;
  service: string;
  internalNotes: string;
}

const SLUG = "northwind";
const PUB_SOC2_ID = "0123456789abcdef0123456789abcdef";
const SOC2_BYTES = Buffer.from("%PDF-1.7 Northwind synthetic SOC 2 Type II report\n");

/**
 * Stateful backend model backing the anonymous public Trust Center routes so tests exercise
 * live publish/withdraw visibility, summary placement, refresh-failure recovery, and live
 * vendor updates reflecting on the public subprocessor list with no second data entry.
 */
function createTrustCenterHarness() {
  const title = "Northwind Trust Center";
  let summary: string | null = "Published security documentation for Northwind customers.";
  let updatedAt: string | null = "2026-12-06T12:00:00Z";
  let subprocessorsEnabled = false;
  let nextPublicStatus: number | null = null;
  let extraDocumentAttribution = false;

  const publications = new Map<string, StoredPublication>([
    [
      PUB_SOC2_ID,
      {
        id: PUB_SOC2_ID,
        title: "SOC 2 Type II Report",
        summary: "Independent service organization control report.",
        fileName: "soc2-2026.pdf",
        contentType: "application/pdf",
        bytes: SOC2_BYTES,
        publishedAt: "2026-12-05T09:30:00Z",
        withdrawnAt: null,
        publishedBy: { id: "priya-shah", displayName: "Priya Shah" },
        updatedBy: null,
        updatedAt: null,
      },
    ],
  ]);

  const vendors = new Map<string, StoredVendor>([
    [
      "v-acme",
      {
        id: "v-acme",
        name: "Acme Cloud Hosting",
        processingRole: "subprocessor",
        status: "in_use",
        ownerMemberId: "priya-shah",
        service: "Primary production cluster",
        internalNotes: "Internal vendor tiering notes",
      },
    ],
    [
      "v-beacon",
      {
        id: "v-beacon",
        name: "Beacon Mail Delivery",
        processingRole: "subprocessor",
        status: "in_use",
        ownerMemberId: "alex-kim",
        service: "Transactional mail relay",
        internalNotes: "Confidential DPA comment",
      },
    ],
    [
      "v-delta",
      {
        id: "v-delta",
        name: "Delta Payroll",
        processingRole: "processor",
        status: "in_use",
        ownerMemberId: "priya-shah",
        service: "Internal HR payroll",
        internalNotes: "Not a customer data subprocessor",
      },
    ],
  ]);

  function publicPayload(): PublicTrustCenter {
    const activeDocuments: PublicTrustCenterDocument[] = [...publications.values()]
      .filter((doc) => doc.withdrawnAt === null)
      .map((doc) => ({
        id: doc.id,
        title: doc.title,
        summary: doc.summary,
        fileName: doc.fileName,
        contentType: doc.contentType,
        sizeBytes: doc.bytes.length,
        publishedAt: doc.publishedAt,
        downloadPath: `/api/public/trust-center/${SLUG}/documents/${doc.id}/download`,
        access: "public" as const,
        ...(extraDocumentAttribution
          ? {
            publishedBy: doc.publishedBy,
            updatedBy: doc.updatedBy,
            updatedAt: doc.updatedAt,
          }
          : {}),
      }));

    const liveSubprocessors: PublicSubprocessor[] = subprocessorsEnabled
      ? [...vendors.values()]
        .filter((vendor) => vendor.processingRole === "subprocessor" && vendor.status === "in_use")
        .sort((left, right) => left.name.toLowerCase().localeCompare(right.name.toLowerCase()))
        .map((vendor) => ({
          name: vendor.name,
          processingRole: vendor.processingRole,
          status: vendor.status,
        }))
      : [];

    return {
      slug: SLUG,
      title,
      summary,
      updatedAt,
      documents: activeDocuments,
      updates: [],
      emailEnabled: false,
      questionnaireUploadsEnabled: false,
      privacyRequestsEnabled: false,
      subprocessorsEnabled,
      subprocessors: liveSubprocessors,
      frameworks: [],
      ndaRequired: false,
      brandAccent: null,
      design: "classic",
      faviconUrl: null,
      logoUrl: null,
      faqs: [],
      commitments: [],
      contactEmail: null,
      privacyUrl: null,
      links: [],
    };
  }

  async function handlePublic(route: Route) {
    const url = new URL(route.request().url());
    const downloadMatch = /^\/api\/public\/trust-center\/([^/]+)\/documents\/([^/]+)\/download$/.exec(url.pathname);
    if (downloadMatch) {
      const [, slug, id] = downloadMatch;
      const doc = slug === SLUG && id ? publications.get(id) : undefined;
      if (!doc || doc.withdrawnAt !== null) {
        return route.fulfill({
          status: 404,
          headers: { "cache-control": "no-store" },
          json: { error: "not_found" },
        });
      }
      return route.fulfill({
        status: 200,
        contentType: doc.contentType,
        headers: {
          "Content-Disposition": `attachment; filename="${doc.fileName}"`,
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
        },
        body: doc.bytes,
      });
    }

    const centerMatch = /^\/api\/public\/trust-center\/([^/]+)$/.exec(url.pathname);
    if (centerMatch) {
      const [, slug] = centerMatch;
      if (nextPublicStatus !== null) {
        const status = nextPublicStatus;
        nextPublicStatus = null;
        return route.fulfill({ status, json: { error: "internal_error" } });
      }
      if (slug !== SLUG) {
        return route.fulfill({
          status: 404,
          headers: { "cache-control": "no-store" },
          json: { error: "not_found" },
        });
      }
      return route.fulfill({
        status: 200,
        headers: { "cache-control": "no-store" },
        json: publicPayload(),
      });
    }

    return route.fallback();
  }

  return {
    payload: publicPayload,
    failNextPublicRead(status = 500) {
      nextPublicStatus = status;
    },
    setSummary(nextSummary: string | null) {
      summary = nextSummary;
      updatedAt = "2026-12-06T15:00:00Z";
    },
    updateDocument(
      id: string,
      updates: {
        title?: string;
        summary?: string | null;
        fileName?: string;
        bytes?: Buffer;
        updatedBy?: { id: string; displayName: string };
        updatedAt?: string;
      },
    ) {
      const doc = publications.get(id);
      if (!doc) throw new Error(`Unknown publication ${id}`);
      if (updates.title !== undefined) doc.title = updates.title;
      if (updates.summary !== undefined) doc.summary = updates.summary;
      if (updates.fileName !== undefined) doc.fileName = updates.fileName;
      if (updates.bytes !== undefined) doc.bytes = updates.bytes;
      if (updates.updatedBy !== undefined) doc.updatedBy = updates.updatedBy;
      doc.updatedAt = updates.updatedAt ?? "2026-12-06T17:00:00Z";
      updatedAt = doc.updatedAt;
    },
    withdrawDocument(id: string) {
      const doc = publications.get(id);
      if (!doc) throw new Error(`Unknown publication ${id}`);
      doc.withdrawnAt = "2026-12-06T14:00:00Z";
      updatedAt = doc.withdrawnAt;
    },
    addDocument(doc: StoredPublication) {
      publications.set(doc.id, doc);
      updatedAt = doc.publishedAt;
    },
    setExtraDocumentAttribution(enabled: boolean) {
      extraDocumentAttribution = enabled;
    },
    setSubprocessorsEnabled(enabled: boolean) {
      subprocessorsEnabled = enabled;
      updatedAt = "2026-12-06T15:00:00Z";
    },
    setVendorRole(id: string, processingRole: ProcessingRole) {
      const vendor = vendors.get(id);
      if (!vendor) throw new Error(`Unknown vendor ${id}`);
      vendor.processingRole = processingRole;
    },
    offboardVendor(id: string) {
      const vendor = vendors.get(id);
      if (!vendor) throw new Error(`Unknown vendor ${id}`);
      vendor.status = "ended";
    },
    async installPublic(
      context: BrowserContext,
      options?: { sessionResponse?: { status: number; json: Record<string, unknown> } },
    ) {
      let sessionCalls = 0;
      const cookieHeaders: Array<string | undefined> = [];
      await context.route("**/api/session", (route) => {
        sessionCalls += 1;
        const answer = options?.sessionResponse ?? { status: 401, json: { error: "sign_in_required" } };
        return route.fulfill(answer);
      });
      await context.route("**/api/public/trust-center/**", (route) => {
        cookieHeaders.push(route.request().headers()["cookie"]);
        return handlePublic(route);
      });
      return {
        getSessionCalls: () => sessionCalls,
        getCookieHeaders: () => [...cookieHeaders],
      };
    },
  };
}

/** Serves the web app's root as the server does on the Trust Center site: `head` is added to the page's head. */
async function serveAsTrustCenterSite(context: BrowserContext, head: string) {
  await context.route((url) => url.pathname === "/", async (route) => {
    const response = await route.fetch();
    const html = (await response.text()).replace("</head>", `${head}</head>`);
    await route.fulfill({ response, body: html });
  });
}

test(
  "anonymous visitor reads published documents and downloads via direct href", { tag: "@narrow" },
  async ({ browser, baseURL, viewport }) => {
    const harness = createTrustCenterHarness();
    const anonymous = await browser.newContext({ baseURL, viewport });
    try {
      expect(await anonymous.cookies()).toEqual([]);
      const spy = await harness.installPublic(anonymous);
      const page = await anonymous.newPage();

      await page.goto(`/trust/${SLUG}`);

      await expect(page.getByRole("heading", { name: "Northwind Trust Center", level: 1 })).toBeVisible();
      await expect(page.getByRole("navigation", { name: "Workspace navigation" })).toHaveCount(0);
      await expect(page.getByRole("heading", { name: /Sign in/i })).toHaveCount(0);

      const docsRegion = page.getByRole("region", { name: "Published documents" });
      await expect(docsRegion).toBeVisible();
      await expect(docsRegion.getByText("SOC 2 Type II Report", { exact: true })).toBeVisible();
      await expect(docsRegion.getByText("soc2-2026.pdf", { exact: true })).toBeVisible();
      await expect(page.getByText("Internal Incident Runbook")).toHaveCount(0);

      const downloadLink = docsRegion.getByRole("link", { name: "Download SOC 2 Type II Report" });
      const expectedHref = `/api/public/trust-center/${SLUG}/documents/${PUB_SOC2_ID}/download`;
      await expect(downloadLink).toHaveAttribute("href", expectedHref);
      await expect(downloadLink).toHaveAttribute("download", "soc2-2026.pdf");

      const downloadPromise = page.waitForEvent("download");
      await downloadLink.click();
      const download = await downloadPromise;
      expect(download.url()).toContain(expectedHref);
      expect(download.suggestedFilename()).toBe("soc2-2026.pdf");

      expect(spy.getSessionCalls()).toBe(0);
    } finally {
      await anonymous.close();
    }
  },
);

test(
  "subprocessor list is hidden by default, read-only once enabled, and reflects live vendor changes",
  async ({ browser, baseURL, viewport }) => {
    const harness = createTrustCenterHarness();
    const anonymous = await browser.newContext({ baseURL, viewport });
    try {
      await harness.installPublic(anonymous);
      const visitorPage = await anonymous.newPage();

      // Default off: subprocessor section and vendors do not appear on the public page.
      await visitorPage.goto(`/trust/${SLUG}`);
      await expect(visitorPage.getByRole("heading", { name: "Northwind Trust Center", level: 1 })).toBeVisible();
      await expect(visitorPage.getByRole("region", { name: "Subprocessors" })).toHaveCount(0);
      await expect(visitorPage.getByText("Acme Cloud Hosting")).toHaveCount(0);
      await expect(visitorPage.getByText("Beacon Mail Delivery")).toHaveCount(0);

      // Operator enables subprocessor list.
      harness.setSubprocessorsEnabled(true);

      await visitorPage.reload();
      const spRegion = visitorPage.getByRole("region", { name: "Subprocessors" });
      await expect(spRegion).toBeVisible();
      await expect(spRegion.getByText("Acme Cloud Hosting", { exact: true })).toBeVisible();
      await expect(spRegion.getByText("Beacon Mail Delivery", { exact: true })).toBeVisible();
      await expect(spRegion.getByText("Subprocessor").first()).toBeVisible();
      await expect(spRegion.getByText("In use").first()).toBeVisible();

      // Non-subprocessor vendor and internal fields must never appear.
      await expect(spRegion.getByText("Delta Payroll")).toHaveCount(0);
      await expect(spRegion.getByText("priya-shah")).toHaveCount(0);
      await expect(spRegion.getByText("Primary production cluster")).toHaveCount(0);
      await expect(spRegion.getByText("Internal vendor tiering notes")).toHaveCount(0);

      // Anonymous visitor cannot edit the subprocessor list.
      await expect(spRegion.getByRole("button")).toHaveCount(0);
      await expect(spRegion.getByRole("textbox")).toHaveCount(0);
      await expect(spRegion.getByRole("switch")).toHaveCount(0);

      // Vendor role and status changes reflect immediately on reload.
      harness.setVendorRole("v-acme", "processor");
      harness.offboardVendor("v-beacon");
      harness.setVendorRole("v-delta", "subprocessor");

      await visitorPage.reload();
      await expect(spRegion.getByText("Acme Cloud Hosting")).toHaveCount(0);
      await expect(spRegion.getByText("Beacon Mail Delivery")).toHaveCount(0);
      await expect(spRegion.getByText("Delta Payroll", { exact: true })).toBeVisible();

      // When no vendors remain as active subprocessors, the public Subprocessors section hides.
      harness.offboardVendor("v-delta");

      await visitorPage.reload();
      await expect(visitorPage.getByRole("region", { name: "Subprocessors" })).toHaveCount(0);
    } finally {
      await anonymous.close();
    }
  },
);

test("the Trust Center site shows its workspace's Trust Center at its own root, with no sign-in or workspace", async ({ browser, baseURL, viewport }) => {
  const harness = createTrustCenterHarness();
  const visitor = await browser.newContext({ baseURL, viewport });
  try {
    const spy = await harness.installPublic(visitor);
    // The server writes these into the site's page (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`).
    const payload = JSON.stringify(harness.payload()).replaceAll("<", "\\u003c");
    await serveAsTrustCenterSite(
      visitor,
      `<meta name="oc-trust-center-site" content="${SLUG}" />`
        + `<script type="application/json" id="oc-public-trust-center">${payload}</script>`,
    );
    const page = await visitor.newPage();

    await page.goto("/");

    await expect(page.getByRole("heading", { name: "Northwind Trust Center", level: 1 })).toBeVisible();
    const docsRegion = page.getByRole("region", { name: "Published documents" });
    await expect(docsRegion.getByRole("link", { name: "Download SOC 2 Type II Report" }))
      .toHaveAttribute("href", `/api/public/trust-center/${SLUG}/documents/${PUB_SOC2_ID}/download`);
    await expect(page.getByRole("navigation", { name: "Workspace navigation" })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: /Sign in/i })).toHaveCount(0);
    await expect(page).toHaveTitle("Northwind Trust Center");
    expect(new URL(page.url()).pathname).toBe("/");
    expect(spy.getSessionCalls()).toBe(0);
  } finally {
    await visitor.close();
  }
});
