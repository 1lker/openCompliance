import { expect, test, type BrowserContext, type Route } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";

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
const UNPUBLISHED_ID = "fedcba9876543210fedcba9876543210";
const SOC2_BYTES = Buffer.from("%PDF-1.7 Northwind synthetic SOC 2 Type II report\n");

/**
 * Stateful backend model shared across anonymous visitor and operator contexts so tests exercise
 * live publish/withdraw visibility, immediate 404 on withdrawn downloads, and live vendor updates
 * reflecting on the public subprocessor list with no second data entry.
 */
function createTrustCenterHarness() {
  let title = "Northwind Trust Center";
  let summary: string | null = "Published security documentation for Northwind customers.";
  let updatedAt: string | null = "2026-12-06T12:00:00Z";
  let subprocessorsEnabled = false;
  let nextPublicStatus: number | null = null;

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

  async function handleOperator(route: Route) {
    const url = new URL(route.request().url());
    const method = route.request().method();

    const withdrawMatch = /^\/api\/trust-center\/documents\/([^/]+)\/withdraw$/.exec(url.pathname);
    if (withdrawMatch && method === "POST") {
      const doc = publications.get(withdrawMatch[1]!);
      if (!doc) return route.fulfill({ status: 404, json: { error: "not_found" } });
      doc.withdrawnAt = "2026-12-06T14:00:00Z";
      updatedAt = doc.withdrawnAt;
      return route.fulfill({ status: 200, json: { status: "withdrawn" } });
    }

    if (url.pathname === "/api/trust-center/settings" && method === "PUT") {
      const body = route.request().postDataJSON() as {
        subprocessorsEnabled?: boolean;
        title?: string;
        summary?: string | null;
      };
      if (typeof body.subprocessorsEnabled === "boolean") subprocessorsEnabled = body.subprocessorsEnabled;
      if (typeof body.title === "string") title = body.title;
      if (body.summary !== undefined) summary = body.summary;
      updatedAt = "2026-12-06T15:00:00Z";
      return route.fulfill({ status: 200, json: { settings: { slug: SLUG, title, summary, subprocessorsEnabled } } });
    }

    const vendorRevisionMatch = /^\/api\/vendors\/([^/]+)\/revisions$/.exec(url.pathname);
    if (vendorRevisionMatch && method === "POST") {
      const vendor = vendors.get(vendorRevisionMatch[1]!);
      if (!vendor) return route.fulfill({ status: 404, json: { error: "not_found" } });
      const body = route.request().postDataJSON() as { processingRole?: ProcessingRole };
      if (body.processingRole) vendor.processingRole = body.processingRole;
      return route.fulfill({ status: 200, json: { vendor } });
    }

    const vendorOffboardMatch = /^\/api\/vendors\/([^/]+)\/offboarding$/.exec(url.pathname);
    if (vendorOffboardMatch && method === "POST") {
      const vendor = vendors.get(vendorOffboardMatch[1]!);
      if (!vendor) return route.fulfill({ status: 404, json: { error: "not_found" } });
      vendor.status = "ended";
      return route.fulfill({ status: 200, json: { vendor } });
    }

    return route.fallback();
  }

  return {
    failNextPublicRead(status = 500) {
      nextPublicStatus = status;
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
    async installOperator(context: BrowserContext) {
      await context.route("**/api/trust-center/**", handleOperator);
      await context.route("**/api/vendors/**", handleOperator);
    },
  };
}

test(
  "anonymous visitor reads published documents, downloads via href, and cannot fetch unpublished documents",
  { tag: "@matrix" },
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

      const downloaded = await page.evaluate(async (path) => {
        const response = await fetch(path, { credentials: "omit" });
        return {
          status: response.status,
          contentDisposition: response.headers.get("content-disposition"),
          body: await response.text(),
        };
      }, expectedHref);
      expect(downloaded.status).toBe(200);
      expect(downloaded.contentDisposition).toContain("soc2-2026.pdf");
      expect(downloaded.body).toBe(SOC2_BYTES.toString("utf8"));

      const unpublishedStatus = await page.evaluate(async (path) => {
        const response = await fetch(path, { credentials: "omit" });
        return response.status;
      }, `/api/public/trust-center/${SLUG}/documents/${UNPUBLISHED_ID}/download`);
      expect(unpublishedStatus).toBe(404);

      expect(spy.getSessionCalls()).toBe(0);

      const accessibility = await scanAccessibility(page, (axe) =>
        axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
      expect(accessibility.violations).toEqual([]);
    } finally {
      await anonymous.close();
    }
  },
);

test(
  "after operator withdraws a document, anonymous reload hides it and direct download returns 404",
  async ({ browser, baseURL, viewport }) => {
    const harness = createTrustCenterHarness();
    const anonymous = await browser.newContext({ baseURL, viewport });
    const operator = await browser.newContext({ baseURL, viewport });
    try {
      await harness.installPublic(anonymous);
      await harness.installOperator(operator);

      const visitorPage = await anonymous.newPage();
      const operatorPage = await operator.newPage();
      await operatorPage.goto("about:blank");
      await operatorPage.route("**/operator-driver", (route) => route.fulfill({ contentType: "text/html", body: "<main></main>" }));
      await operatorPage.goto("/operator-driver");

      const downloadPath = `/api/public/trust-center/${SLUG}/documents/${PUB_SOC2_ID}/download`;

      await visitorPage.goto(`/trust/${SLUG}`);
      await expect(visitorPage.getByText("SOC 2 Type II Report", { exact: true })).toBeVisible();
      const statusBefore = await visitorPage.evaluate(async (path) => (await fetch(path, { credentials: "omit" })).status, downloadPath);
      expect(statusBefore).toBe(200);

      const withdrawStatus = await operatorPage.evaluate(async (id) => {
        const res = await fetch(`/api/trust-center/documents/${id}/withdraw`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ workspaceId: "northwind", memberId: "priya-shah" }),
        });
        return res.status;
      }, PUB_SOC2_ID);
      expect(withdrawStatus).toBe(200);

      await visitorPage.reload();
      await expect(visitorPage.getByText("SOC 2 Type II Report")).toHaveCount(0);
      await expect(visitorPage.getByRole("heading", { name: "No published documents", level: 3 })).toBeVisible();

      const statusAfter = await visitorPage.evaluate(async (path) => (await fetch(path, { credentials: "omit" })).status, downloadPath);
      expect(statusAfter).toBe(404);
    } finally {
      await anonymous.close();
      await operator.close();
    }
  },
);

test(
  "subprocessor list is hidden by default, read-only once enabled, and reflects live vendor changes",
  { tag: "@matrix" },
  async ({ browser, baseURL, viewport }) => {
    const harness = createTrustCenterHarness();
    const anonymous = await browser.newContext({ baseURL, viewport });
    const operator = await browser.newContext({ baseURL, viewport });
    try {
      await harness.installPublic(anonymous);
      await harness.installOperator(operator);

      const visitorPage = await anonymous.newPage();
      const operatorPage = await operator.newPage();
      await operatorPage.route("**/operator-driver", (route) => route.fulfill({ contentType: "text/html", body: "<main></main>" }));
      await operatorPage.goto("/operator-driver");

      // Default off: subprocessor section and vendors do not appear on the public page.
      await visitorPage.goto(`/trust/${SLUG}`);
      await expect(visitorPage.getByRole("heading", { name: "Northwind Trust Center", level: 1 })).toBeVisible();
      await expect(visitorPage.getByRole("region", { name: "Subprocessors" })).toHaveCount(0);
      await expect(visitorPage.getByText("Acme Cloud Hosting")).toHaveCount(0);
      await expect(visitorPage.getByText("Beacon Mail Delivery")).toHaveCount(0);

      // Operator enables subprocessor list.
      const enableStatus = await operatorPage.evaluate(async () => {
        const res = await fetch("/api/trust-center/settings", {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ workspaceId: "northwind", memberId: "priya-shah", subprocessorsEnabled: true }),
        });
        return res.status;
      });
      expect(enableStatus).toBe(200);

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

      // Update vendors through the existing vendor API only — no Trust Center edit.
      await operatorPage.evaluate(async () => {
        await fetch("/api/vendors/v-acme/revisions", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ processingRole: "processor" }),
        });
        await fetch("/api/vendors/v-beacon/offboarding", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ status: "ended" }),
        });
        await fetch("/api/vendors/v-delta/revisions", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ processingRole: "subprocessor" }),
        });
      });

      await visitorPage.reload();
      await expect(spRegion.getByText("Acme Cloud Hosting")).toHaveCount(0);
      await expect(spRegion.getByText("Beacon Mail Delivery")).toHaveCount(0);
      await expect(spRegion.getByText("Delta Payroll", { exact: true })).toBeVisible();

      // When no vendors remain as active subprocessors, clean empty state appears.
      await operatorPage.evaluate(async () => {
        await fetch("/api/vendors/v-delta/offboarding", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ status: "ended" }),
        });
      });

      await visitorPage.reload();
      await expect(spRegion.getByRole("heading", { name: "No subprocessors listed", level: 3 })).toBeVisible();
    } finally {
      await anonymous.close();
      await operator.close();
    }
  },
);

test("shows an error Banner with Retry on failure and recovers on retry", async ({ browser, baseURL, viewport }) => {
  const harness = createTrustCenterHarness();
  harness.failNextPublicRead(500);

  const anonymous = await browser.newContext({ baseURL, viewport });
  try {
    await harness.installPublic(anonymous);
    const page = await anonymous.newPage();

    await page.goto(`/trust/${SLUG}`);
    const main = page.getByRole("main");
    const alert = main.getByRole("alert");
    await expect(alert).toBeVisible();
    await expect(main.getByRole("heading", { name: "Could not load the Trust Center", level: 2 })).toBeVisible();

    await main.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(main.getByRole("alert")).toHaveCount(0);
    await expect(main.getByRole("heading", { name: "Northwind Trust Center", level: 1 })).toBeVisible();
    await expect(main.getByText("SOC 2 Type II Report", { exact: true })).toBeVisible();
  } finally {
    await anonymous.close();
  }
});

test("shows a clean not-found state for an unknown Trust Center slug", async ({ browser, baseURL, viewport }) => {
  const harness = createTrustCenterHarness();
  const anonymous = await browser.newContext({ baseURL, viewport });
  try {
    const spy = await harness.installPublic(anonymous);
    const page = await anonymous.newPage();

    await page.goto("/trust/does-not-exist");
    const main = page.getByRole("main");
    await expect(main.getByRole("heading", { name: "Trust Center not found", level: 2 })).toBeVisible();
    await expect(main.getByRole("alert")).toHaveCount(0);
    await expect(page.getByRole("navigation", { name: "Workspace navigation" })).toHaveCount(0);
    expect(spy.getSessionCalls()).toBe(0);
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
