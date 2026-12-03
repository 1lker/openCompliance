import { createHash } from "node:crypto";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import {
  decodeGoogleConsentStart,
  decodeGoogleLatestRun,
  GOOGLE_DIRECTORY_CALLBACK_PATH,
  GOOGLE_DIRECTORY_EXPORT_FILENAME,
  GOOGLE_DIRECTORY_EXPORT_FORMAT,
  GOOGLE_DIRECTORY_READ_SCOPE,
  GOOGLE_DIRECTORY_RULE_VERSION,
} from "../src/google-workspace/transport";
import type { NarrowedGoogleRecordedRun } from "../src/google-workspace/types";

const operatorAccess: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "alpha-operator",
  role: "operator",
};

const demoOperatorAccess: WorkspaceAccess = {
  workspaceId: "demo",
  memberId: "demo-operator",
  role: "operator",
};

const reviewerAccess: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "alpha-reviewer",
  role: "reviewer",
};

const testerAccess: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "alpha-tester",
  role: "tester",
};

const participantAccess: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "alpha-participant",
  role: "participant",
};

const sampleCheck: Check = {
  id: "check-alpha-1",
  title: "Alpha change approval",
  description: "Synthetic check for shell navigation.",
  repository: "sample/alpha-core",
  checkedAt: "2026-12-02T09:00:00Z",
  status: "passed",
  rule: "Independent review required before merge.",
  observations: [],
};

const completePassedRun: NarrowedGoogleRecordedRun = {
  id: "41",
  recordedAt: "2026-12-03T10:15:30.125000Z",
  receipt: {
    customerId: "C0123abcd_customer_prod",
    selectedUserIds: ["114509812345678901234", "114509812345678909999"],
    coverage: "complete",
    sourceError: null,
    check: {
      ruleVersion: GOOGLE_DIRECTORY_RULE_VERSION,
      outcome: "passed",
    },
    observations: [
      {
        id: "114509812345678901234",
        customerId: "C0123abcd_customer_prod",
        isAdmin: true,
        suspended: false,
        archived: false,
        isEnrolledIn2Sv: true,
        isEnforcedIn2Sv: true,
      },
      {
        id: "114509812345678909999",
        customerId: "C0123abcd_customer_prod",
        isAdmin: true,
        suspended: false,
        archived: false,
        isEnrolledIn2Sv: true,
        isEnforcedIn2Sv: true,
      },
    ],
  },
};

const completeFailedRun: NarrowedGoogleRecordedRun = {
  id: "42",
  recordedAt: "2026-12-03T10:45:00Z",
  receipt: {
    customerId: "C0123abcd_customer_prod",
    selectedUserIds: ["114509812345678901234", "114509812345678909999"],
    coverage: "complete",
    sourceError: null,
    check: {
      ruleVersion: GOOGLE_DIRECTORY_RULE_VERSION,
      outcome: "failed",
    },
    observations: [
      {
        id: "114509812345678901234",
        customerId: "C0123abcd_customer_prod",
        isAdmin: true,
        suspended: false,
        archived: false,
        isEnrolledIn2Sv: true,
        isEnforcedIn2Sv: true,
      },
      {
        id: "114509812345678909999",
        customerId: "C0123abcd_customer_prod",
        isAdmin: true,
        suspended: false,
        archived: false,
        isEnrolledIn2Sv: true,
        isEnforcedIn2Sv: false,
      },
    ],
  },
};

const incompleteScopeDeniedRun: NarrowedGoogleRecordedRun = {
  id: "43",
  recordedAt: "2026-12-03T11:20:05Z",
  receipt: {
    customerId: "C0123abcd_customer_prod",
    selectedUserIds: ["114509812345678901234", "114509812345678909999"],
    coverage: "incomplete",
    sourceError: "scope_denied",
    check: {
      ruleVersion: GOOGLE_DIRECTORY_RULE_VERSION,
      outcome: "insufficient_evidence",
    },
    observations: [],
  },
};

function buildOverview(access: WorkspaceAccess, checks: readonly Check[] = [sampleCheck]): Overview {
  return {
    access,
    total: checks.length,
    passed: checks.filter((entry) => entry.status === "passed").length,
    failed: checks.filter((entry) => entry.status === "failed").length,
    insufficientEvidence: checks.filter((entry) => entry.status === "insufficient_evidence").length,
    repositoryCount: new Set(checks.map((entry) => entry.repository)).size,
    latestCheckedAt: checks[0]?.checkedAt ?? null,
    recentChecks: checks.slice(0, 5).map(({ id, title, repository, checkedAt, status }) => ({
      id,
      title,
      repository,
      checkedAt,
      status,
    })),
  };
}

function buildExportPayload(run: NarrowedGoogleRecordedRun, workspaceId = operatorAccess.workspaceId) {
  const body = JSON.stringify({
    format: GOOGLE_DIRECTORY_EXPORT_FORMAT,
    workspaceId,
    runId: run.id,
    recordedAt: run.recordedAt,
    receipt: run.receipt,
  });
  const sha256 = `sha256:${createHash("sha256").update(body, "utf8").digest("hex")}`;
  return { body, sha256 };
}

async function expectNoHorizontalOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

async function expectZeroAxeViolations(page: Page) {
  const accessibility = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"])
    .analyze();
  expect(
    accessibility.violations.map(({ id, nodes }) => ({
      id,
      nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
    })),
  ).toEqual([]);
}

async function expectZeroBrowserSecretOrConsentPersistence(page: Page) {
  const snapshot = await page.evaluate(() => ({
    localStorageKeys: Object.keys(window.localStorage),
    localStorageValues: Object.values(window.localStorage),
    sessionStorageKeys: Object.keys(window.sessionStorage),
    sessionStorageValues: Object.values(window.sessionStorage),
    cookie: document.cookie,
    historyState: window.history.state,
  }));

  for (const key of snapshot.localStorageKeys) {
    expect(key).not.toMatch(/google|oauth|pkce|token|secret|state|code|consent/i);
  }
  for (const val of snapshot.localStorageValues) {
    expect(val).not.toMatch(/accounts\.google\.com|code_challenge|client_secret|ya29\./i);
  }
  expect(snapshot.sessionStorageKeys).toEqual([]);
  expect(snapshot.sessionStorageValues).toEqual([]);
  expect(snapshot.cookie).not.toMatch(/google|oauth|pkce|state|code|verifier/i);
  expect(snapshot.historyState).toBeNull();
}

async function expectMobileTapTargets(page: Page, selector: string) {
  const width = page.viewportSize()?.width ?? 1440;
  if (width >= 1024) return;
  const boxes = await page.locator(selector).evaluateAll((elements) =>
    elements
      .filter((el) => {
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0;
      })
      .map((el) => {
        const rect = el.getBoundingClientRect();
        return { tag: el.tagName, text: el.textContent?.trim() ?? "", height: rect.height };
      }),
  );
  expect(boxes.length).toBeGreaterThan(0);
  for (const box of boxes) {
    expect(box.height, `${box.tag} "${box.text}" tap target height`).toBeGreaterThanOrEqual(44);
  }
}

async function openNavigation(page: Page): Promise<Locator> {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (!compact) {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    return sidebar;
  }
  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  await expect(toggle).toBeVisible();
  await toggle.click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function closeCompactNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) return;
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  if (await drawer.isVisible()) {
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
  }
}

test.describe("Google Workspace transport & callback navigation contracts", () => {
  test("enforces coverage vs. verdict invariants and refuses untrusted OAuth URLs or callback SPA interception", () => {
    expect(decodeGoogleLatestRun({ latest: null })).toEqual({ latest: null });
    expect(decodeGoogleLatestRun({ latest: completePassedRun }).latest?.receipt.check.outcome).toBe("passed");
    expect(decodeGoogleLatestRun({ latest: completeFailedRun }).latest?.receipt.check.outcome).toBe("failed");
    expect(decodeGoogleLatestRun({ latest: incompleteScopeDeniedRun }).latest?.receipt.coverage).toBe("incomplete");

    // Incomplete coverage can never pass or report partial observations
    expect(() =>
      decodeGoogleLatestRun({
        latest: {
          ...incompleteScopeDeniedRun,
          receipt: {
            ...incompleteScopeDeniedRun.receipt,
            check: { ruleVersion: GOOGLE_DIRECTORY_RULE_VERSION, outcome: "passed" },
          },
        },
      }),
    ).toThrow();

    expect(() =>
      decodeGoogleLatestRun({
        latest: {
          ...incompleteScopeDeniedRun,
          receipt: {
            ...incompleteScopeDeniedRun.receipt,
            observations: [completePassedRun.receipt.observations[0]],
          },
        },
      }),
    ).toThrow();

    // Reject my_customer alias and invalid run IDs
    expect(() =>
      decodeGoogleLatestRun({
        latest: {
          ...completePassedRun,
          id: "0",
        },
      }),
    ).toThrow();
    expect(() =>
      decodeGoogleLatestRun({
        latest: {
          ...completePassedRun,
          receipt: { ...completePassedRun.receipt, customerId: "my_customer" },
        },
      }),
    ).toThrow();

    // Validate OAuth authorization URL strictly
    const validConsentUrl =
      "https://accounts.google.com/o/oauth2/v2/auth?client_id=client-1&redirect_uri=https%3A%2F%2Fcompliance.example%2Fapi%2Fconnectors%2Fgoogle-workspace%2Fcallback&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fadmin.directory.user.readonly&access_type=online&state=abc&code_challenge_method=S256&code_challenge=xyz";
    expect(decodeGoogleConsentStart({ authorizationUrl: validConsentUrl })).toEqual({
      authorizationUrl: validConsentUrl,
    });
    expect(() =>
      decodeGoogleConsentStart({ authorizationUrl: "http://accounts.google.com/o/oauth2/v2/auth" }),
    ).toThrow();
    expect(() =>
      decodeGoogleConsentStart({ authorizationUrl: "https://evil.example/o/oauth2/v2/auth" }),
    ).toThrow();
  });
});

test.describe("Google Workspace Directory operator screen", () => {
  test("shows Google Workspace in operator navigation and blocks reviewer, tester, and participant with zero connector reads", async ({
    page,
  }) => {
    let activeAccess: WorkspaceAccess = operatorAccess;
    let connectorRequests = 0;

    await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/overview", (route) =>
      route.fulfill({ json: buildOverview(activeAccess) }),
    );
    await page.route("**/api/checks", (route) =>
      route.fulfill({ json: { access: activeAccess, checks: [sampleCheck] } }),
    );
    await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
    await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
    await page.route("**/api/external-findings*", (route) =>
      route.fulfill({ json: { findings: [], nextAfter: null } }),
    );
    await page.route("**/api/policy-acknowledgements*", (route) =>
      route.fulfill({ json: { access: participantAccess, assignments: [], nextBefore: null } }),
    );
    await page.route("**/api/connectors/google-workspace/**", (route) => {
      connectorRequests += 1;
      return route.fulfill({ json: { latest: null } });
    });

    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Overview", exact: true, level: 1 })).toBeVisible();
    const opNav = await openNavigation(page);
    const gwsLink = opNav.getByRole("link", { name: "Google Workspace", exact: true });
    await expect(gwsLink).toBeVisible();
    await gwsLink.click();

    await expect(page).toHaveURL("/?view=google-workspace");
    await expect(
      page.getByRole("heading", { name: "Google Workspace", exact: true, level: 1 }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "No Directory runs recorded yet", exact: true }),
    ).toBeVisible();
    expect(connectorRequests).toBeGreaterThanOrEqual(1);
    await expectMobileTapTargets(page, ".gws-connector-root button, .gws-back-link");
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // Non-operator roles: Reviewer, Tester, Participant
    connectorRequests = 0;
    for (const nonOperator of [reviewerAccess, testerAccess, participantAccess]) {
      activeAccess = nonOperator;
      await page.goto("/?view=google-workspace");
      await expect(
        page.getByRole("heading", { name: "View unavailable", exact: true }),
      ).toBeVisible();
      await expect(page.getByRole("button", { name: "Start Directory consent" })).toHaveCount(0);
      await expect(page.getByRole("link", { name: "Google Workspace", exact: true })).toHaveCount(0);
      if (nonOperator.role !== "participant") {
        const nav = await openNavigation(page);
        await expect(nav.getByRole("link", { name: "Google Workspace", exact: true })).toHaveCount(0);
        await closeCompactNavigation(page);
      }
      await expectZeroAxeViolations(page);
      await expectNoHorizontalOverflow(page);
    }
    expect(connectorRequests).toBe(0);

    // Demo workspace operator: explains demo restriction + self-hoster setup without hitting connector API
    activeAccess = demoOperatorAccess;
    await page.goto("/?view=google-workspace");
    await expect(
      page.getByRole("heading", {
        name: "Google Workspace Directory is disabled in the demo workspace",
        exact: true,
      }),
    ).toBeVisible();
    await expect(page.getByRole("button", { name: "Start Directory consent" })).toHaveCount(0);
    await expect(page.getByText(/\bConnected\b/i)).toHaveCount(0);
    expect(connectorRequests).toBe(0);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("handles disabled consent (shared OIDC off and start 404), displays exact self-hoster settings, and still exports retained runs", async ({
    page,
    baseURL,
  }) => {
    let oidcEnabled = false;
    const expectedOrigin = new URL(baseURL ?? "http://127.0.0.1:4173").origin;
    const { body: exportedBody, sha256: exportedSha256 } = buildExportPayload(completePassedRun);

    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) =>
      route.fulfill({ json: { oidc: oidcEnabled } }),
    );
    await page.route("**/api/connectors/google-workspace/latest", (route) =>
      route.fulfill({ json: { latest: completePassedRun } }),
    );
    await page.route("**/api/connectors/google-workspace/start", (route) =>
      route.fulfill({ status: 404, json: { error: "not_found" } }),
    );
    await page.route("**/api/connectors/google-workspace/runs/41/export", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        headers: {
          "Content-Disposition": `attachment; filename="${GOOGLE_DIRECTORY_EXPORT_FILENAME}"`,
          "X-Content-SHA256": exportedSha256,
        },
        body: exportedBody,
      }),
    );

    await page.goto("/?view=google-workspace");
    await expect(
      page.getByText("Shared OIDC sign-in required for new Directory consent", { exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("button", { name: "Start Directory consent" })).toHaveCount(0);
    await expect(page.getByText(/\bConnected\b/i)).toHaveCount(0);

    // Exact self-hoster configuration guidance
    await expect(
      page.getByText(`${expectedOrigin}${GOOGLE_DIRECTORY_CALLBACK_PATH}`, { exact: true }),
    ).toBeVisible();
    await expect(page.getByText(GOOGLE_DIRECTORY_READ_SCOPE, { exact: true })).toBeVisible();
    for (const envVar of [
      "OPEN_COMPLIANCE_GOOGLE_WORKSPACE",
      "OPEN_COMPLIANCE_GOOGLE_CUSTOMER",
      "OPEN_COMPLIANCE_GOOGLE_USER_IDS",
      "OPEN_COMPLIANCE_GOOGLE_CLIENT_ID",
      "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE",
    ]) {
      await expect(page.getByText(envVar, { exact: true })).toBeVisible();
    }
    await expect(page.getByText(/verify-google-directory/)).toBeVisible();

    // Retained run remains readable and exportable even while consent start is disabled
    await expect(page.getByText("C0123abcd_customer_prod", { exact: true })).toBeVisible();
    const downloadPromise = page.waitForEvent("download");
    const exportButton = page.getByRole("button", { name: "Export Directory run", exact: true });
    await exportButton.focus();
    await exportButton.press("Enter");
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe(GOOGLE_DIRECTORY_EXPORT_FILENAME);
    const stream = await download.createReadStream();
    const chunks: Buffer[] = [];
    for await (const chunk of stream) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    expect(Buffer.concat(chunks).toString("utf8")).toBe(exportedBody);
    await expect(exportButton).toBeFocused();
    await expect(page.getByText(exportedSha256, { exact: true })).toBeVisible();
    await expectZeroBrowserSecretOrConsentPersistence(page);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // Now enable shared OIDC, verify start 404 shows unconfigured workspace alert while preserving the run
    oidcEnabled = true;
    await page.reload();
    const startButton = page.getByRole("button", { name: "Start Directory consent", exact: true });
    await expect(startButton).toBeVisible();
    await startButton.click();
    await expect(
      page.getByRole("alert").filter({
        hasText: "Google Workspace connector is not configured for this workspace",
      }),
    ).toBeVisible();
    await expect(startButton).toHaveCount(0);
    await expect(page.getByText("C0123abcd_customer_prod", { exact: true })).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Export Directory run", exact: true }),
    ).toBeEnabled();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("renders complete (passed & failed) and incomplete (scope_denied) runs with independent coverage vs. verdict across Light and Dark modes", async ({
    page,
  }) => {
    let activeRun: NarrowedGoogleRecordedRun = completeFailedRun;

    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/connectors/google-workspace/latest", (route) =>
      route.fulfill({ json: { latest: activeRun } }),
    );

    // 1. Complete run with failed 2SV enforcement
    await page.goto("/?view=google-workspace");
    const coverageRegion = page.getByRole("region", { name: "Source coverage", exact: true });
    const verdictRegion = page.getByRole("region", { name: "Rule verdict", exact: true });
    await expect(coverageRegion.getByText("Complete", { exact: true })).toBeVisible();
    await expect(verdictRegion.getByText("Failed", { exact: true })).toBeVisible();
    await expect(verdictRegion.getByText(GOOGLE_DIRECTORY_RULE_VERSION, { exact: true })).toBeVisible();

    const observationsTable = page.getByRole("table", {
      name: "Selected account observations",
      exact: true,
    });
    await expect(observationsTable).toBeVisible();
    await expect(observationsTable.getByText("114509812345678901234", { exact: true })).toBeVisible();
    await expect(observationsTable.getByText("114509812345678909999", { exact: true })).toBeVisible();
    await expect(observationsTable.getByText("Not enforced", { exact: true })).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // 2. Incomplete run (scope_denied -> Insufficient evidence, empty observations explanation)
    activeRun = incompleteScopeDeniedRun;
    await page.reload();
    await expect(coverageRegion.getByText("Incomplete", { exact: true })).toBeVisible();
    await expect(coverageRegion.getByText("scope_denied", { exact: true })).toBeVisible();
    await expect(
      coverageRegion.getByText(
        "Google Directory did not grant access to the selected account.",
        { exact: true },
      ),
    ).toBeVisible();
    await expect(verdictRegion.getByText("Insufficient evidence", { exact: true })).toBeVisible();
    await expect(verdictRegion.getByText("Passed", { exact: true })).toHaveCount(0);
    await expect(
      page.getByText("No account observations recorded", { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("table", { name: "Selected account observations", exact: true }),
    ).toHaveCount(0);

    // Switch to Dark mode and verify contrast + zero overflow
    const nav = await openNavigation(page);
    await nav.getByRole("button", { name: /Appearance/ }).click();
    await page.getByRole("menuitemradio", { name: "Dark", exact: true }).click();
    await closeCompactNavigation(page);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("triggers on-demand PKCE redirect only on explicit click, preserves server callback form, and stores zero tokens/state", async ({
    page,
    baseURL,
  }) => {
    const origin = new URL(baseURL ?? "http://127.0.0.1:4173").origin;
    let startCalls = 0;
    const googleAuthUrl =
      "https://accounts.google.com/o/oauth2/v2/auth?client_id=test-client&redirect_uri="
      + encodeURIComponent(`${origin}${GOOGLE_DIRECTORY_CALLBACK_PATH}`)
      + "&response_type=code&scope="
      + encodeURIComponent(GOOGLE_DIRECTORY_READ_SCOPE)
      + "&access_type=online&state=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&code_challenge_method=S256&code_challenge=pkce-challenge";

    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/connectors/google-workspace/latest", (route) =>
      route.fulfill({ json: { latest: null } }),
    );
    await page.route("**/api/connectors/google-workspace/start", (route) => {
      startCalls += 1;
      expect(route.request().method()).toBe("POST");
      return route.fulfill({ json: { authorizationUrl: googleAuthUrl } });
    });
    const callbackUrl = `${origin}${GOOGLE_DIRECTORY_CALLBACK_PATH}?state=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&code=4/0AVGzR1-synthetic`;
    await page.route("https://accounts.google.com/o/oauth2/v2/auth*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/html",
        body: `<!doctype html><html lang="en"><title>Google OAuth</title><a href="${callbackUrl}">Approve Directory read scope</a></html>`,
      }),
    );
    await page.route(/\/api\/connectors\/google-workspace\/callback/, (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/html",
        headers: {
          "Referrer-Policy": "origin",
          "Content-Security-Policy":
            "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        },
        body: '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Google Workspace consent</title><main><h1>Google Workspace</h1><form method="post" action="/api/connectors/google-workspace/complete"><input type="hidden" name="state" value="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"><input type="hidden" name="code" value="4/0AVGzR1-synthetic"><button>Collect selected admin evidence</button></form></main></html>',
      }),
    );

    await page.goto("/?view=google-workspace");
    await expect(
      page.getByRole("button", { name: "Start Directory consent", exact: true }),
    ).toBeVisible();
    expect(startCalls).toBe(0);
    await expectZeroBrowserSecretOrConsentPersistence(page);

    // Verify SPA click handler never intercepts /api/connectors/google-workspace/* links
    const callbackPrevented = await page.evaluate((href) => {
      const root = document.querySelector(".workspace-app");
      if (!root) throw new Error("Missing .workspace-app");
      const link = document.createElement("a");
      link.href = href;
      root.appendChild(link);
      let preventedByApp = false;
      window.addEventListener(
        "click",
        (ev) => {
          preventedByApp = ev.defaultPrevented;
          ev.preventDefault();
        },
        { once: true },
      );
      link.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0 }));
      link.remove();
      return preventedByApp;
    }, callbackUrl);
    expect(callbackPrevented).toBe(false);

    await page.getByRole("button", { name: "Start Directory consent", exact: true }).click();
    expect(startCalls).toBe(1);
    await expect(page).toHaveURL(googleAuthUrl);
    await page.getByRole("link", { name: "Approve Directory read scope", exact: true }).click();
    await expect(
      page.getByRole("button", { name: "Collect selected admin evidence", exact: true }),
    ).toBeVisible();
    const formAction = await page.locator("form").getAttribute("action");
    expect(formAction).toBe("/api/connectors/google-workspace/complete");
    await expectZeroBrowserSecretOrConsentPersistence(page);
  });

  test("enforces 401 sign-in, 403 denied, 404 scope unavailable, and rejects 404/422/tampered exports before saving", async ({
    page,
  }) => {
    let sessionStatus: 200 | 401 = 200;
    let latestMode: "ready" | 401 | 403 | 404 = "ready";
    let exportMode: 404 | 422 | "tampered_hash" | "wrong_workspace" | 403 | 401 = 404;
    let downloadsTriggered = 0;
    page.on("download", () => {
      downloadsTriggered += 1;
    });

    const validExport = buildExportPayload(completePassedRun);
    const wrongWorkspaceExport = buildExportPayload(completePassedRun, "foreign-workspace");

    await page.route("**/api/session", (route) =>
      sessionStatus === 200
        ? route.fulfill({ json: operatorAccess })
        : route.fulfill({ status: 401, json: { error: "sign_in_required" } }),
    );
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/connectors/google-workspace/latest", (route) => {
      if (latestMode === "ready") {
        return route.fulfill({ json: { latest: completePassedRun } });
      }
      return route.fulfill({ status: latestMode, json: { error: "refused" } });
    });
    await page.route("**/api/connectors/google-workspace/runs/41/export", (route) => {
      if (exportMode === 404 || exportMode === 422 || exportMode === 403 || exportMode === 401) {
        return route.fulfill({ status: exportMode, json: { error: "refused" } });
      }
      if (exportMode === "tampered_hash") {
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          headers: {
            "X-Content-SHA256":
              "sha256:0000000000000000000000000000000000000000000000000000000000000000",
          },
          body: validExport.body,
        });
      }
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        headers: {
          "X-Content-SHA256": wrongWorkspaceExport.sha256,
        },
        body: wrongWorkspaceExport.body,
      });
    });

    await page.goto("/?view=google-workspace");
    const exportButton = page.getByRole("button", { name: "Export Directory run", exact: true });
    await expect(exportButton).toBeVisible();

    // 1. Export 404 -> Run outside operator scope
    exportMode = 404;
    await exportButton.click();
    await expect(
      page.getByRole("alert").filter({ hasText: "Run outside operator scope" }),
    ).toBeVisible();

    // 2. Export 422 -> Stored receipt cannot be exported
    exportMode = 422;
    await exportButton.click();
    await expect(
      page.getByRole("alert").filter({ hasText: "Stored receipt cannot be exported" }),
    ).toBeVisible();

    // 3. Tampered X-Content-SHA256 -> Export integrity check failed, zero browser downloads
    exportMode = "tampered_hash";
    await exportButton.click();
    await expect(
      page.getByRole("alert").filter({ hasText: "Export integrity check failed" }),
    ).toBeVisible();
    await expect(page.getByText(validExport.sha256)).toHaveCount(0);

    // 4. Matching SHA-256 of foreign workspace bundle -> Export integrity check failed
    exportMode = "wrong_workspace";
    await exportButton.click();
    await expect(
      page.getByRole("alert").filter({ hasText: "Export integrity check failed" }),
    ).toBeVisible();
    expect(downloadsTriggered).toBe(0);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // 5. Latest 404 -> Google Workspace operator access unavailable
    latestMode = 404;
    await page.reload();
    await expect(
      page.getByRole("heading", {
        name: "Google Workspace operator access unavailable",
        exact: true,
      }),
    ).toBeVisible();
    await expect(page.getByText("C0123abcd_customer_prod")).toHaveCount(0);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // 6. Latest 403 -> Workspace access unavailable (clears loaded evidence)
    latestMode = 403;
    await page.reload();
    await expect(
      page.getByRole("heading", { name: "Workspace access unavailable", exact: true }),
    ).toBeVisible();
    await expect(page.getByText("C0123abcd_customer_prod")).toHaveCount(0);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // 7. 401 -> Sign in to view Google Workspace
    sessionStatus = 401;
    latestMode = 401;
    await page.reload();
    await expect(
      page.getByRole("heading", { name: "Sign in to view Google Workspace", exact: true }),
    ).toBeVisible();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });
});
