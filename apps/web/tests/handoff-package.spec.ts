import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { makeHandoffPreview, routeHandoffPreview } from "./support/handoffPreview";
import { expectNotSetUp } from "./support/notSetUp";
import { person } from "./support/people";

type HandoffExport = components["schemas"]["HandoffExport"];
type SigningKey = components["schemas"]["SigningKey"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } as const;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } as const;
const priya = person("priya-shah", "Priya Shah");
const daniel = person("daniel-okafor", "Daniel Okafor");
const engagement = {
  id: "soc2-fieldwork", workspaceId: "northwind", title: "SOC 2 Type II fieldwork", ...releasedTeam,
  createdByMemberId: "priya-shah", periodFrom: "2026-07-01", periodUntil: "2026-12-31", periodState: "in_progress",
  createdAt: "2026-11-02T09:00:00Z", createdBy: priya,
} satisfies components["schemas"]["AuditEngagement"];
const activeFingerprint = "3f1c 9a0e 7b42 d815 60ac e93b 2d7f 41c8 a5e0 9b36 0c72 f4d1 18be 6a09 c3f5 72e4";
const retiredFingerprint = "b04e 1d9a 62f3 8c57 e1a0 4b92 7d3c 05f8 9e61 a2d4 c7b0 3f15 86ea 2c49 d0b7 5a13";
const newFingerprint = "61d2 0f8b 93ce 4a17 b5e6 2c09 d84f 7a31 e0b9 5c62 1f4a 8d73 c2e5 09b6 47fa 3d18";
const pastExports: HandoffExport[] = [
  {
    id: "2", exportedAt: "2026-12-01T15:42:00Z", exportedBy: daniel, engagementState: "open",
    packageDigest: `sha256:${"7c3e9a41".repeat(8)}`, packageSize: 2_418_903, keyFingerprint: activeFingerprint,
  },
  {
    id: "1", exportedAt: "2026-11-20T10:05:00Z", exportedBy: priya, engagementState: "open",
    packageDigest: `sha256:${"e2b15d08".repeat(8)}`, packageSize: 1_906_112, keyFingerprint: retiredFingerprint,
  },
];
const keys: SigningKey[] = [
  {
    id: "2", publicKey: "6Zw1E1y8mJ5o0b3+VtqN6pQhVYw0k1u8b0r2mJx4n7A=", fingerprint: activeFingerprint,
    activatedAt: "2026-11-24T08:30:00Z", retiredAt: null, createdBy: priya, createdForExportId: null,
  },
  {
    id: "1", publicKey: "q3s7HkPz1wF0b9cXr2LmV5uT8yN4eJ6aD1gK0oQ3iZE=", fingerprint: retiredFingerprint,
    activatedAt: "2026-11-02T09:00:00Z", retiredAt: "2026-11-24T08:30:00Z", createdBy: null, createdForExportId: "1",
  },
];

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const width = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(width).toBeLessThanOrEqual(page.viewportSize()!.width);
}

async function mockEngagement(
  page: Page,
  history: { signingConfigured: boolean; signingFingerprint: string | null; exports: HandoffExport[] },
  access: WorkspaceAccess = operator,
) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access, engagements: [engagement], nextAfter: null },
  }));
  await page.route(`**/api/audit-engagements/${engagement.id}`, (route) => route.fulfill({
    json: { access, engagement, selections: [] },
  }));
  await page.route(`**/api/audit-engagements/${engagement.id}/feedback*`, (route) => route.fulfill({
    json: { access, entries: [], nextBefore: null },
  }));
  await page.route(`**/api/audit-engagements/${engagement.id}/exports`, (route) => route.fulfill({
    json: { access, ...history, nextAfter: null },
  }));
  await routeHandoffPreview(page, engagement.id, makeHandoffPreview(access));
}

async function openPanel(page: Page) {
  await page.goto(`/?view=engagements&engagement=${engagement.id}`);
  await page.getByRole("button", { name: "Export handoff", exact: true }).click();
  return page.getByRole("dialog", { name: "Export handoff package" });
}

test("lists every exported package with who exported it, when and its digest, beside the signing fingerprint", { tag: ["@narrow", "@webkit"] }, async ({ page }) => {
  await mockEngagement(page, { signingConfigured: true, signingFingerprint: activeFingerprint, exports: pastExports });
  const exports: unknown[] = [];
  await page.route(`**/api/audit-engagements/${engagement.id}/export`, (route) => {
    exports.push(route.request().postDataJSON());
    return route.fulfill({ status: 200, contentType: "application/zip", body: Buffer.from("PK\u0005\u0006") });
  });

  const panel = await openPanel(page);
  const past = panel.getByRole("list", { name: "Past exports" });
  await expect(past.getByRole("listitem")).toHaveCount(2);
  await expect(past.getByRole("listitem").first()).toContainText("Daniel Okafor");
  await expect(past.getByRole("listitem").first()).toContainText("Open at export");
  await expect(past.getByRole("listitem").first()).toContainText("1 Dec 2026, 15:42 UTC");
  await expect(past.getByRole("button", { name: "Copy manifest digest" })).toHaveCount(2);
  await expect(panel.getByRole("button", { name: "Copy signing key fingerprint" })).toBeVisible();
  await expect(panel.getByText(activeFingerprint, { exact: true })).toBeVisible();
  await expect(panel.getByText("no certification decision and no audit opinion", { exact: false })).toBeVisible();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  const exportButton = panel.getByRole("button", { name: "Export package", exact: true });
  await expect(exportButton).toBeEnabled();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    exportButton.click(),
  ]);
  expect(download.suggestedFilename()).toBe("open-compliance-audit-handoff.zip");
  expect(exports).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
  await expect(page.getByLabel("Notifications").getByText("Package exported", { exact: true })).toBeVisible();
});

test("shows NotSetUp without Export package, Signing key, or empty Past exports when signing is not set up", async ({ page }) => {
  await mockEngagement(page, { signingConfigured: false, signingFingerprint: null, exports: [] });
  let exports = 0;
  await page.route(`**/api/audit-engagements/${engagement.id}/export`, (route) => {
    exports += 1;
    return route.fulfill({ status: 409, json: { error: "handoff_signing_not_configured" } });
  });

  const panel = await openPanel(page);
  const notSetUp = panel.getByRole("group", { name: "Audit handoff signing" });
  await expectNotSetUp(notSetUp, { isOperator: true, inSetupCheck: false });
  await expect(panel.getByRole("link", { name: /Open Workspace settings|Open Setup check/ })).toHaveCount(0);
  await expect(panel).not.toContainText(/OPEN_COMPLIANCE_/);
  await expect(panel.getByRole("button", { name: "Export package" })).toHaveCount(0);
  await expect(panel.getByRole("heading", { name: "Signing key" })).toHaveCount(0);
  await expect(panel.getByRole("heading", { name: "Past exports" })).toHaveCount(0);
  await expect(panel.getByRole("heading", { name: "No package exported yet" })).toHaveCount(0);
  expect(exports).toBe(0);
  await expectAccessible(page);
});

test("tells a reviewer to ask an operator when signing is not set up while keeping past exports readable", async ({ page }) => {
  await mockEngagement(page, { signingConfigured: false, signingFingerprint: null, exports: pastExports }, reviewer);

  const panel = await openPanel(page);
  const notSetUp = panel.getByRole("group", { name: "Audit handoff signing" });
  await expectNotSetUp(notSetUp, { isOperator: false, inSetupCheck: false });
  await expect(panel.getByRole("link", { name: /Open Workspace settings|Open Setup check/ })).toHaveCount(0);
  await expect(panel).not.toContainText(/OPEN_COMPLIANCE_/);
  await expect(panel.getByRole("button", { name: "Export package" })).toHaveCount(0);
  await expect(panel.getByRole("heading", { name: "Signing key" })).toHaveCount(0);
  const past = panel.getByRole("list", { name: "Past exports" });
  await expect(past.getByRole("listitem")).toHaveCount(2);
  await expectAccessible(page);
});

test("keeps loaded past exports under a refresh banner when loading older exports fails, and recovers on Retry", async ({ page }) => {
  await mockEngagement(page, { signingConfigured: true, signingFingerprint: activeFingerprint, exports: [] });
  await page.unroute(`**/api/audit-engagements/${engagement.id}/exports`);
  let failOlder = true;
  let olderAttempts = 0;
  await page.route(new RegExp(`/api/audit-engagements/${engagement.id}/exports(?:\\?|$)`), (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "2") {
      olderAttempts += 1;
      if (failOlder) {
        return route.fulfill({ status: 500, json: { error: "internal_error" } });
      }
      return route.fulfill({
        json: {
          access: operator,
          signingConfigured: true,
          signingFingerprint: activeFingerprint,
          exports: [pastExports[1]!],
          nextAfter: null,
        },
      });
    }
    return route.fulfill({
      json: {
        access: operator,
        signingConfigured: true,
        signingFingerprint: activeFingerprint,
        exports: [pastExports[0]!],
        nextAfter: "2",
      },
    });
  });

  const panel = await openPanel(page);
  const pastSection = panel.getByRole("region", { name: "Past exports" });
  const pastList = pastSection.getByRole("list", { name: "Past exports" });
  await expect(pastList.getByRole("listitem")).toHaveCount(1);
  await expect(pastList.getByRole("listitem").first()).toContainText("Daniel Okafor");

  await pastSection.getByRole("button", { name: "Show older exports", exact: true }).click();
  const refreshBanner = pastSection.getByRole("status").filter({ has: page.locator("time") });
  await expect(refreshBanner).toBeVisible();
  await expect(refreshBanner.locator("time")).toHaveCount(1);
  await expect(refreshBanner.locator("h3")).toHaveCount(0);
  await expect(refreshBanner.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(pastSection.getByRole("alert")).toHaveCount(0);
  await expect(pastList.getByRole("listitem")).toHaveCount(1);
  await expect(pastList.getByRole("listitem").first()).toContainText("Daniel Okafor");
  expect(olderAttempts).toBe(1);
  await expectAccessible(page);

  failOlder = false;
  await refreshBanner.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(refreshBanner).toHaveCount(0);
  await expect(pastSection.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(pastSection.getByRole("alert")).toHaveCount(0);
  await expect(pastList.getByRole("listitem")).toHaveCount(2);
  await expect(pastList.getByRole("listitem").nth(1)).toContainText("Priya Shah");
  await expect(pastSection.getByRole("button", { name: "Show older exports" })).toHaveCount(0);
  expect(olderAttempts).toBe(2);
});

test("shows a load failure banner without a duplicate heading when initial past exports fail, and loads them on Retry", async ({ page }) => {
  await mockEngagement(page, { signingConfigured: true, signingFingerprint: activeFingerprint, exports: [] });
  await page.unroute(`**/api/audit-engagements/${engagement.id}/exports`);
  let failInitial = true;
  let attempts = 0;
  await page.route(new RegExp(`/api/audit-engagements/${engagement.id}/exports(?:\\?|$)`), (route) => {
    attempts += 1;
    if (failInitial) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        signingConfigured: true,
        signingFingerprint: activeFingerprint,
        exports: pastExports,
        nextAfter: null,
      },
    });
  });

  const panel = await openPanel(page);
  const pastSection = panel.getByRole("region", { name: "Past exports" });
  const loadAlert = pastSection.getByRole("alert");
  await expect(loadAlert).toBeVisible();
  await expect(loadAlert.locator("h3")).toHaveCount(0);
  await expect(pastSection.getByRole("status").filter({ has: page.getByRole("button", { name: "Retry" }) })).toHaveCount(0);
  await expect(pastSection.getByRole("list", { name: "Past exports" })).toHaveCount(0);
  await expectAccessible(page);

  const attemptsBeforeRetry = attempts;
  failInitial = false;
  await pastSection.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(pastSection.getByRole("alert")).toHaveCount(0);
  await expect(pastSection.getByRole("button", { name: "Retry" })).toHaveCount(0);
  const pastList = pastSection.getByRole("list", { name: "Past exports" });
  await expect(pastList.getByRole("listitem")).toHaveCount(2);
  await expect(pastList.getByRole("listitem").first()).toContainText("Daniel Okafor");
  expect(attempts).toBe(attemptsBeforeRetry + 1);
});

test("rotates the signing key after a confirmation, keeps the retired key listed and retries with the same request", { tag: "@narrow" }, async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, checkedAt: "2026-12-03T09:30:00Z", ready: true, nextStep: "open_evidence",
      probes: [
        { id: "oidc_discovery", status: "ok", code: "issuer_discovered" },
        { id: "github_app", status: "ok", code: "repository_visible" },
        { id: "active_operator", status: "ok", code: "operator_present" },
      ] },
  }));
  let current = keys;
  await page.route("**/api/handoff-signing-keys", (route) => route.fulfill({
    json: { access: operator, configured: true, keys: current, nextAfter: null },
  }));
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: { access: operator, identity: { mode: "production", collectionPaused: false } },
  }));
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, drills: [], nextBefore: null },
  }));
  const rotations: Array<Record<string, unknown>> = [];
  await page.route("**/api/handoff-signing-keys/rotate", (route) => {
    rotations.push(route.request().postDataJSON());
    if (rotations.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    current = [
      { ...keys[0]!, id: "3", fingerprint: newFingerprint, activatedAt: "2026-12-04T07:00:00Z" },
      { ...keys[0]!, retiredAt: "2026-12-04T07:00:00Z" },
      keys[1]!,
    ];
    return route.fulfill({ json: { access: operator, configured: true, keys: current, nextAfter: null } });
  });

  await page.goto("/settings/workspace?section=audits");
  const list = page.getByRole("list", { name: "Signing keys" });
  await expect(list.getByRole("listitem")).toHaveCount(2);
  await expect(list.getByRole("listitem").first()).toContainText("Active");
  await expect(list.getByRole("listitem").nth(1)).toContainText("Retired");
  await expect(list.getByRole("listitem").first()).toContainText("since 24 Nov 2026, 08:30 UTC");
  await expect(list.getByRole("listitem").nth(1)).toContainText("signed from 2 Nov 2026, 09:00 UTC to 24 Nov 2026, 08:30 UTC");
  await expect(list.getByText(retiredFingerprint, { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Rotate key", exact: true }).click();
  const dialog = page.getByRole("alertdialog", { name: "Rotate the signing key?" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  await dialog.getByRole("button", { name: "Rotate key", exact: true }).click();
  await expect(dialog).toContainText("The key was not rotated. Try again.");
  await dialog.getByRole("button", { name: "Rotate key", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByLabel("Notifications").getByText("Signing key rotated", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Audit handoff signing" })).toBeFocused();
  await expect(list.getByRole("listitem")).toHaveCount(3);
  expect(rotations).toHaveLength(2);
  expect(rotations[1]).toEqual(rotations[0]);
  expect(rotations[0]).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^rotate-key/),
  });
});
