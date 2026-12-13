import { expect, test } from "@playwright/test";

import type { WorkspaceAccess } from "../src/api";
import type { Finding, FindingDetails, Report } from "../src/external-findings/transport";
import { routeChecks } from "./support/checkRoutes";

const tester: WorkspaceAccess = { workspaceId: "northwind", memberId: "aisha-khan", role: "tester" };
const finding: Finding = {
  id: "finding-101",
  workspaceId: "northwind",
  title: "TLS 1.1 enabled on legacy ingress",
  scope: "Verify external TLS termination on the legacy ingress.",
  createdByMemberId: "priya-shah",
  testerMemberId: "aisha-khan",
  remediationOwnerMemberId: "diego-alvarez",
  createdAt: "2026-10-10T09:00:00Z",
};
const latestReport: Report = {
  id: "report-2",
  findingId: finding.id,
  revisionNumber: 2,
  recordedByMemberId: "aisha-khan",
  assessedOn: "2026-10-20",
  recordedAt: "2026-10-20T16:45:00Z",
  documentReference: "NORTHWIND-RPT-2026-002.pdf",
  documentDigest: `sha256:${"b".repeat(64)}`,
  summary: "TLS 1.1 is still accepted on the secondary entry point.",
  outcome: "still_open",
};

test("keeps a 404 undecided until the pending session check finishes", async ({ page }) => {
  let holding = false;
  let sessionChecks = 0;
  let notFoundAnswers = 0;
  const released: Array<() => void> = [];
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: tester, checks: [] } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: { access: tester, memberIds: [], nextAfter: null },
  }));
  await page.route("**/api/session", async (route) => {
    if (holding) {
      sessionChecks += 1;
      await new Promise<void>((resolve) => released.push(resolve));
    }
    await route.fulfill({ json: tester });
  });
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [finding], nextAfter: null } });
    }
    if (request.method() === "GET" && url.searchParams.has("beforeRevision")) {
      notFoundAnswers += 1;
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    if (request.method() === "GET") {
      const details: FindingDetails = { ...finding, reports: [latestReport], nextBeforeRevision: 1, reportFileLimits: null };
      return route.fulfill({ json: details });
    }
    notFoundAnswers += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto(`/?view=findings&finding=${finding.id}`);
  await expect(page.getByRole("button", { name: "Record retest", exact: true })).toBeVisible();

  // Asking for older reports gets a 404 and starts a session check that stays pending.
  holding = true;
  await page.getByRole("navigation", { name: "Report history pages" }).getByRole("button", { name: /next/i }).click();
  await expect.poll(() => sessionChecks).toBe(1);

  // A report submitted meanwhile also gets a 404.
  await page.getByRole("button", { name: "Record retest", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record retest" });
  await drawer.getByRole("radio", { name: /^Resolved/ }).check();
  await drawer.getByLabel(/Assessed on/i).fill("2026-10-21");
  await drawer.getByLabel(/External document reference/i).fill("NORTHWIND-RPT-2026-003.pdf");
  await drawer.getByLabel(/Revision fingerprint/i).fill(`sha256:${"c".repeat(64)}`);
  await drawer.getByLabel(/Report summary/i).fill("Retest after the configuration change.");
  await drawer.getByRole("button", { name: "Record retest", exact: true }).click();
  await expect.poll(() => notFoundAnswers).toBe(2);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));

  // Until the session is confirmed, neither 404 may declare the finding gone.
  await expect(page.getByRole("heading", { name: "Finding unavailable", exact: true })).toHaveCount(0);

  holding = false;
  released.splice(0).forEach((release) => release());
  await expect(page.getByRole("heading", { name: "Finding unavailable", exact: true })).toBeVisible();
});
