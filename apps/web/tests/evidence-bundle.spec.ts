import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";

import type { Check, WorkspaceAccess } from "../src/api";
import type { paths } from "../src/generated/schema";
import { routeChecks } from "./support/checkRoutes";

type ReviewResponse =
  paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];

const access = { workspaceId: "example", memberId: "reviewer", role: "reviewer" } satisfies WorkspaceAccess;
const baseCheck = {
  description: "Synthetic evidence fixture.",
  repository: "example/dispatch",
  checkedAt: "2026-11-25T12:00:00Z",
  status: "passed",
  rule: "Independent approval is required.",
  observations: [],
} satisfies Omit<Check, "id" | "title">;
const jsonCheck = { ...baseCheck, id: "record-json", title: "JSON-only check" } satisfies Check;
const bundledCheck = { ...baseCheck, id: "raw-capture", title: "Captured approval", bundleAvailable: true } satisfies Check;
const bundlePath = "**/api/checks/raw-capture/bundle";
const bundleName = "Download verification bundle";
const reviewDigest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const archive = Buffer.alloc(1024);
const bundleResponse = {
  contentType: "application/x-tar",
  headers: { "Content-Disposition": 'attachment; filename="evidence-bundle.tar"' },
  body: archive,
};

function mockReviews(page: Page, checksById: Record<string, Check>, isAuthorized = () => true) {
  return page.route("**/api/checks/*/review", (route) => {
    if (!isAuthorized()) {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    const match = /\/api\/checks\/([^/]+)\/review$/.exec(new URL(route.request().url()).pathname);
    const target = match?.[1] ? checksById[decodeURIComponent(match[1])] : undefined;
    if (!target) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    const payload: ReviewResponse = {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      role: access.role,
      checkId: target.id,
      evidenceRevisionDigest: reviewDigest,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: target,
    };
    return route.fulfill({ json: payload });
  });
}

test("downloads the exact scoped verification bundle and preserves the JSON action", { tag: "@matrix" }, async ({ page }) => {
  await routeChecks(page, (route) => route.fulfill({ json: {
    checks: [jsonCheck, bundledCheck], access,
  } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await mockReviews(page, { [jsonCheck.id]: jsonCheck, [bundledCheck.id]: bundledCheck });
  await page.route("**/api/checks/record-json/export", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ workspaceId: access.workspaceId });
    await route.fulfill({ json: { id: jsonCheck.id } });
  });
  await page.route(bundlePath, async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ workspaceId: access.workspaceId });
    await route.fulfill(bundleResponse);
  });

  await page.goto("/?view=evidence");
  const bundle = page.getByRole("button", { name: bundleName, exact: true });
  const json = page.getByRole("button", { name: "Download evidence", exact: true });
  await expect(page.getByRole("article", { name: jsonCheck.title })).toBeVisible();
  await expect(bundle).toHaveCount(0);
  const [jsonDownload] = await Promise.all([page.waitForEvent("download"), json.click()]);
  expect(jsonDownload.suggestedFilename()).toBe("evidence.json");

  await page.getByRole("button", { name: `${bundledCheck.title} ${bundledCheck.repository}`, exact: true }).click();
  await expect(json).toBeVisible();
  const [tarDownload] = await Promise.all([page.waitForEvent("download"), bundle.click()]);
  expect(tarDownload.suggestedFilename()).toBe("evidence-bundle.tar");
  expect(await readFile(await tarDownload.path())).toEqual(archive);
  expect(await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth)).toBe(false);
});

test("keeps bundle access scoped and sanitizes unavailable responses", { tag: "@matrix" }, async ({ page }) => {
  let session: "demo" | "authenticated" | "expired" = "demo";
  let status = 403;
  let downloads = 0;
  page.on("download", () => { downloads += 1; });
  await routeChecks(page, (route) => session === "expired"
    ? route.fulfill({ status: 401 })
    : route.fulfill({ json: { checks: [bundledCheck], access: session === "authenticated" ? access : null } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await mockReviews(page, { [bundledCheck.id]: bundledCheck }, () => session !== "expired");
  await page.route(bundlePath, (route) => route.fulfill({ status, json: { error: "Private diagnostic fixture" } }));

  await page.goto("/?view=evidence");
  const bundle = page.getByRole("button", { name: bundleName, exact: true });
  await expect(page.getByRole("article", { name: bundledCheck.title })).toBeVisible();
  await expect(bundle).toHaveCount(0);

  session = "authenticated";
  await page.reload();
  const feedback = page.getByRole("alert").filter({ hasText: "Could not download this verification bundle." });
  for (const failure of [403, 404]) {
    status = failure;
    const response = page.waitForResponse(bundlePath);
    await bundle.click();
    expect((await response).status()).toBe(failure);
    await expect(feedback).toBeVisible();
    await expect(page.getByText("Private diagnostic fixture")).toHaveCount(0);
    expect(downloads).toBe(0);
  }

  status = 401;
  session = "expired";
  await bundle.click();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
  await expect(bundle).toHaveCount(0);
  expect(downloads).toBe(0);
});

test("cancels a pending bundle when session revalidation reports expiry", { tag: "@matrix" }, async ({ page }) => {
  let authorized = true;
  let releaseBundle!: () => void;
  let bundleSettled!: () => void;
  let downloads = 0;
  page.on("download", () => { downloads += 1; });
  const held = new Promise<void>((resolve) => { releaseBundle = resolve; });
  const completed = new Promise<void>((resolve) => { bundleSettled = resolve; });
  await routeChecks(page, (route) => authorized
    ? route.fulfill({ json: { checks: [bundledCheck], access } })
    : route.fulfill({ status: 401 }));
  await page.route("**/api/session", (route) => authorized
    ? route.fulfill({ json: access })
    : route.fulfill({ status: 401 }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockReviews(page, { [bundledCheck.id]: bundledCheck }, () => authorized);
  await page.route(bundlePath, async (route) => {
    await held;
    try {
      await route.fulfill(bundleResponse);
    } finally {
      bundleSettled();
    }
  });

  try {
    await page.goto("/?view=evidence");
    const started = page.waitForRequest(bundlePath);
    await page.getByRole("button", { name: bundleName, exact: true }).click();
    await started;
    const canceled = page.waitForEvent("requestfailed", (request) => request.url().endsWith("/bundle"));
    authorized = false;
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
    await canceled;
    releaseBundle();
    await completed;
    expect(downloads).toBe(0);
  } finally {
    releaseBundle();
  }
});
