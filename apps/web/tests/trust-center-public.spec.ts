import { expect, test, type BrowserContext, type Route } from "@playwright/test";
import type { components } from "../src/generated/schema";

type PublicTrustCenter = components["schemas"]["PublicTrustCenter"];
type PublicTrustCenterDocument = components["schemas"]["PublicTrustCenterDocument"];

interface StoredPublication {
  id: string;
  title: string;
  summary: string | null;
  fileName: string;
  contentType: string;
  bytes: Buffer;
  publishedAt: string;
}

const SLUG = "northwind";
const PUB_SOC2_ID = "0123456789abcdef0123456789abcdef";
const SOC2_BYTES = Buffer.from("%PDF-1.7 Northwind synthetic SOC 2 Type II report\n");

/** Answers the anonymous public Trust Center routes with one published document. */
function createTrustCenterHarness() {
  const title = "Northwind Trust Center";
  const summary = "Published security documentation for Northwind customers.";
  const updatedAt = "2026-12-06T12:00:00Z";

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
      },
    ],
  ]);

  function publicPayload(): PublicTrustCenter {
    const activeDocuments: PublicTrustCenterDocument[] = [...publications.values()]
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
      }));

    return {
      slug: SLUG,
      title,
      summary,
      updatedAt,
      documents: activeDocuments,
      policies: [],
      updates: [],
      emailEnabled: false,
      questionnaireUploadsEnabled: false,
      privacyRequestsEnabled: false,
      subprocessorsEnabled: false,
      subprocessors: [],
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
      if (!doc) {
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
    async installPublic(context: BrowserContext) {
      let sessionCalls = 0;
      await context.route("**/api/session", (route) => {
        sessionCalls += 1;
        return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
      });
      await context.route("**/api/public/trust-center/**", handlePublic);
      return { getSessionCalls: () => sessionCalls };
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
  "anonymous visitor reads and downloads published documents", { tag: "@narrow" },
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

      const requested = page.waitForResponse((response) => response.url().endsWith(expectedHref));
      const downloadPromise = page.waitForEvent("download");
      await downloadLink.click();
      expect((await requested).status()).toBe(200);
      const download = await downloadPromise;
      expect(download.suggestedFilename()).toBe("soc2-2026.pdf");

      expect(spy.getSessionCalls()).toBe(0);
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
