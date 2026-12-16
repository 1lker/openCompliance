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
const PUB_ISO_ID = "11223344556677889900aabbccddeeff";
const SOC2_BYTES = Buffer.from("%PDF-1.7 Northwind synthetic SOC 2 Type II report\n");
const ISO_BYTES = Buffer.from("%PDF-1.7 Northwind synthetic ISO 27001 certificate\n");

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
      subprocessorsEnabled,
      subprocessors: liveSubprocessors,
      frameworks: [],
      ndaRequired: false,
      brandAccent: null,
      faviconUrl: null,
      faqs: [],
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
  "anonymous visitor reads published documents and downloads via direct href",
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
  "renders custom summaries directly under the public heading without boilerplate or an Overview section",
  async ({ browser, baseURL, viewport }) => {
    const harness = createTrustCenterHarness();
    const shortSummary = "Published security documentation for Northwind customers.";
    const longSummary = [
      "Northwind publishes verified security assurance reports and architecture documentation for current and prospective customers.",
      "Contact security@northwind.example with questions.",
    ].join("\n");
    const anonymous = await browser.newContext({ baseURL, viewport });
    try {
      await harness.installPublic(anonymous);
      const page = await anonymous.newPage();

      // Short single-line summary renders directly in the page header, with no Overview section or canned description.
      await page.goto(`/trust/${SLUG}`);
      await expect(page).toHaveTitle("Northwind Trust Center");
      const main = page.getByRole("main");
      const header = main.locator("header").filter({
        has: page.getByRole("heading", { name: "Northwind Trust Center", level: 1 }),
      });
      await expect(header.getByText(shortSummary, { exact: true })).toBeVisible();
      await expect(header.getByText("Security documents approved for public disclosure.")).toHaveCount(0);
      await expect(main.getByRole("region", { name: "Overview" })).toHaveCount(0);
      await expect(main.getByRole("heading", { level: 2 })).toHaveText(["Published documents"]);

      // Long multi-line summary renders directly under the heading before sections, with no Overview heading.
      harness.setSummary(longSummary);
      harness.setSubprocessorsEnabled(true);
      await page.reload();

      await expect(main.getByText("Northwind publishes verified security assurance reports")).toBeVisible();
      await expect(main.getByText("Contact security@northwind.example with questions.")).toBeVisible();
      await expect(main.getByRole("region", { name: "Overview" })).toHaveCount(0);
      await expect(main.getByRole("heading", { level: 2 })).toHaveText([
        "Published documents",
        "Subprocessors",
      ]);

      // Blank summary omits description cleanly with no canned boilerplate.
      harness.setSummary("   ");
      await page.reload();
      await expect(main.getByText("Security documents approved for public disclosure.")).toHaveCount(0);
      await expect(main.getByRole("region", { name: "Overview" })).toHaveCount(0);
    } finally {
      await anonymous.close();
    }
  },
);

test(
  "after a document is updated in place or withdrawn, anonymous reload reflects only the live public state",
  async ({ browser, baseURL, viewport }) => {
    const harness = createTrustCenterHarness();
    const anonymous = await browser.newContext({ baseURL, viewport });
    try {
      await harness.installPublic(anonymous);
      const visitorPage = await anonymous.newPage();

      await visitorPage.goto(`/trust/${SLUG}`);
      const docsRegion = visitorPage.getByRole("region", { name: "Published documents" });
      await expect(docsRegion.getByText("SOC 2 Type II Report", { exact: true })).toBeVisible();
      await expect(docsRegion.getByRole("link", { name: "Download SOC 2 Type II Report" })).toBeVisible();

      // In-place update by a second operator changes title, summary, filename, and downloaded bytes at
      // the same publication ID without exposing either the original publisher or the updater publicly.
      const v2Bytes = Buffer.from("%PDF-1.7 Northwind synthetic SOC 2 Type II report v2\n");
      harness.updateDocument(PUB_SOC2_ID, {
        title: "SOC 2 Type II Report (2027)",
        summary: "Updated annual attestation.",
        fileName: "soc2-2027.pdf",
        bytes: v2Bytes,
        updatedBy: { id: "omar-haddad", displayName: "Omar Haddad" },
        updatedAt: "2026-12-06T17:00:00Z",
      });

      // Even if a raw public API payload carried extra publisher/updater attribution fields, the
      // public client decoder and UI strip them and render neither.
      harness.setExtraDocumentAttribution(true);

      await visitorPage.reload();
      await expect(docsRegion.getByText("SOC 2 Type II Report (2027)", { exact: true })).toBeVisible();
      await expect(docsRegion.getByText("Updated annual attestation.", { exact: true })).toBeVisible();
      await expect(docsRegion.getByText("soc2-2027.pdf", { exact: true })).toBeVisible();
      await expect(visitorPage.getByText(/Priya Shah|priya-shah|Omar Haddad|omar-haddad/)).toHaveCount(0);
      await expect(visitorPage.getByText(/Published by|Updated by/)).toHaveCount(0);
      harness.setExtraDocumentAttribution(false);
      const updatedDownload = docsRegion.getByRole("link", { name: "Download SOC 2 Type II Report (2027)" });
      await expect(updatedDownload).toHaveAttribute("download", "soc2-2027.pdf");

      harness.withdrawDocument(PUB_SOC2_ID);

      await visitorPage.reload();
      await expect(visitorPage.getByText("SOC 2 Type II Report (2027)")).toHaveCount(0);
      await expect(visitorPage.getByRole("link", { name: /Download SOC 2/ })).toHaveCount(0);
      await expect(visitorPage.getByRole("heading", { name: "Nothing published yet", level: 3 })).toBeVisible();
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

test("shows an error Banner with Retry on failure and recovers on retry", async ({ browser, baseURL, viewport }) => {
  const harness = createTrustCenterHarness();
  harness.failNextPublicRead(500);

  const anonymous = await browser.newContext({ baseURL, viewport });
  try {
    const spy = await harness.installPublic(anonymous);
    const page = await anonymous.newPage();

    // Initial load failure shows an alert Banner with Retry and recovers on retry.
    await page.goto(`/trust/${SLUG}`);
    const main = page.getByRole("main");
    const alert = main.getByRole("alert");
    await expect(alert).toBeVisible();
    await expect(main.getByRole("heading", { name: "Could not load the Trust Center", level: 2 })).toBeVisible();

    await main.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(main.getByRole("alert")).toHaveCount(0);
    await expect(main.getByRole("heading", { name: "Northwind Trust Center", level: 1 })).toBeVisible();
    const docsRegion = main.getByRole("region", { name: "Published documents" });
    await expect(docsRegion.getByText("SOC 2 Type II Report", { exact: true })).toBeVisible();
    await expect(docsRegion.getByRole("link", { name: "Download SOC 2 Type II Report" })).toBeVisible();

    // Refresh failure keeps loaded published documents visible under a warning Banner and recovers on Retry.
    harness.failNextPublicRead(500);
    await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));

    const refreshHeading = main.getByRole("heading", { name: "Could not refresh the Trust Center", level: 2 });
    await expect(refreshHeading).toBeVisible();
    await expect(main.getByRole("alert")).toHaveCount(0);
    await expect(docsRegion.getByText("SOC 2 Type II Report", { exact: true })).toBeVisible();
    await expect(docsRegion.getByRole("link", { name: "Download SOC 2 Type II Report" })).toBeVisible();

    harness.addDocument({
      id: PUB_ISO_ID,
      title: "ISO 27001 Certificate",
      summary: "Current information security management certification.",
      fileName: "iso27001-2026.pdf",
      contentType: "application/pdf",
      bytes: ISO_BYTES,
      publishedAt: "2026-12-06T16:00:00Z",
      withdrawnAt: null,
    });

    await main.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(refreshHeading).toHaveCount(0);
    await expect(docsRegion.getByText("SOC 2 Type II Report", { exact: true })).toBeVisible();
    await expect(docsRegion.getByText("ISO 27001 Certificate", { exact: true })).toBeVisible();

    // Unknown Trust Center slug shows a clean not-found state without internal chrome, product title, or session reads.
    await page.goto("/trust/does-not-exist");
    await expect(page).toHaveTitle("Trust Center not found");
    await expect(main.getByRole("heading", { name: "Trust Center not found", level: 1 })).toBeVisible();
    await expect(main.getByRole("alert")).toHaveCount(0);
    await expect(page.getByRole("navigation", { name: "Workspace navigation" })).toHaveCount(0);
    expect(spy.getSessionCalls()).toBe(0);
  } finally {
    await anonymous.close();
  }
});

test("public Trust Center respects OS dark mode by default and offers a theme-only menu without workspace accents", async ({ browser, baseURL, viewport }) => {
  const harness = createTrustCenterHarness();
  const anonymous = await browser.newContext({ baseURL, viewport, colorScheme: "dark" });
  try {
    await harness.installPublic(anonymous);
    const page = await anonymous.newPage();

    await page.goto(`/trust/${SLUG}`);
    await expect(page.getByRole("heading", { name: "Northwind Trust Center", level: 1 })).toBeVisible();
    await expect(page.locator("html")).not.toHaveAttribute("data-theme");

    await page.getByRole("button", { name: "Theme", exact: true }).click();
    await expect(page.getByRole("menuitemradio", { name: "System", exact: true })).toHaveAttribute("aria-checked", "true");
    await expect(page.getByRole("menuitemradio", { name: "Light", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitemradio", { name: "Dark", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitemradio", { name: "Amber", exact: true })).toHaveCount(0);
    await expect(page.getByRole("menuitemradio", { name: "Monochrome", exact: true })).toHaveCount(0);

    await page.getByRole("menuitemradio", { name: "Light", exact: true }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    expect(await page.evaluate(() => window.localStorage.getItem("open-compliance.public-theme"))).toBe("light");
    expect(await page.evaluate(() => window.localStorage.getItem("open-compliance.appearance"))).toBeNull();
  } finally {
    await anonymous.close();
  }
});

test("visiting the public Trust Center while signed in omits internal workspace chrome", async ({ browser, baseURL, viewport }) => {
  const harness = createTrustCenterHarness();
  const signedIn = await browser.newContext({ baseURL, viewport });
  try {
    if (baseURL) {
      await signedIn.addCookies([{ name: "open_compliance_session", value: "synthetic-cookie", url: baseURL }]);
    }
    const spy = await harness.installPublic(signedIn, {
      sessionResponse: {
        status: 200,
        json: { workspaceId: SLUG, memberId: "priya-shah", role: "operator" },
      },
    });

    const page = await signedIn.newPage();
    await page.goto(`/trust/${SLUG}`);

    await expect(page.getByRole("heading", { name: "Northwind Trust Center", level: 1 })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Workspace navigation" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
    expect(spy.getSessionCalls()).toBe(0);
    expect(spy.getCookieHeaders().every((cookie) => cookie === undefined)).toBe(true);
  } finally {
    await signedIn.close();
  }
});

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

test("the Trust Center site without its data shows not found, never the workspace app", async ({ browser, baseURL, viewport }) => {
  const visitor = await browser.newContext({ baseURL, viewport });
  try {
    let sessionCalls = 0;
    const read: string[] = [];
    await visitor.route("**/api/session", (route) => {
      sessionCalls += 1;
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    });
    await visitor.route("**/api/public/trust-center/**", (route) => {
      read.push(new URL(route.request().url()).pathname);
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });
    // The server names the site's workspace in the page, but has no data to put in it.
    await serveAsTrustCenterSite(visitor, `<meta name="oc-trust-center-site" content="${SLUG}" />`);
    const page = await visitor.newPage();

    await page.goto("/");

    await expect(page.getByRole("heading", { name: "Trust Center not found", level: 1 })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Workspace navigation" })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: /Sign in/i })).toHaveCount(0);
    expect([...new Set(read)]).toEqual([`/api/public/trust-center/${SLUG}`]);
    expect(sessionCalls).toBe(0);
  } finally {
    await visitor.close();
  }
});
