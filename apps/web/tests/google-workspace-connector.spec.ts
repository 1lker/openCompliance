import { createHash } from "node:crypto";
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
import { scanAccessibility } from "./support/accessibility";
import { connector, disconnected, routeInventory } from "./support/connectorInventory";
import { routeChecks } from "./support/checkRoutes";
import {
  contractProperties,
  contractValues,
  googleLatestReply,
  googleStatusReply,
} from "./support/google-contract";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, expectOneToastOnly, notifications } from "./support/toast";

const operatorAccess: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const demoOperatorAccess: WorkspaceAccess = {
  workspaceId: "demo",
  memberId: "priya-shah",
  role: "operator",
};

const reviewerAccess: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marcus-lee",
  role: "reviewer",
};

const testerAccess: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "elena-garcia",
  role: "tester",
};

const participantAccess: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "tom-okafor",
  role: "participant",
};

const sampleCheck: Check = {
  id: "check-northwind-1",
  title: "Production change approval",
  description: "Every production change is approved by a second engineer.",
  repository: "northwind/payments-api",
  checkedAt: "2026-12-02T09:00:00Z",
  status: "passed",
  rule: "Independent review required before merge.",
  observations: [],
};

const completePassedRun: NarrowedGoogleRecordedRun = {
  id: "41",
  recordedAt: "2026-12-03T10:15:30.125000Z",
  checkId: "check-northwind-google-41",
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
  checkId: "check-northwind-google-42",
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
  checkId: null,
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

// Every latest-run reply carries the connection health beside the run, as the API contract defines.
const verifiedHealth = { health: "verified" } as const;

function buildOverview(access: WorkspaceAccess, checks: readonly Check[] = [sampleCheck]): Overview {
  return {
    access,
    total: checks.length,
    passed: checks.filter((entry) => entry.status === "passed").length,
    failed: checks.filter((entry) => entry.status === "failed").length,
    insufficientEvidence: checks.filter((entry) => entry.status === "insufficient_evidence").length,
    repositoryCount: new Set(checks.map((entry) => entry.repository)).size,
    tenantCount: 0,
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

/** Answers the connector status read; later routes take precedence over a catch-all registered before. */
async function routeGoogleStatus(page: Page, reply: () => Record<string, unknown> = () => googleStatusReply()) {
  await page.route("**/api/connectors/google-workspace/status", (route) => route.fulfill({ json: reply() }));
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

function fact(page: Page, label: string) {
  return page.getByRole("region", { name: "Connection", exact: true })
    .locator("dt", { hasText: new RegExp(`^${label}$`) })
    .locator("xpath=following-sibling::dd[1]");
}

async function expectNoHorizontalOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

async function expectZeroAxeViolations(page: Page) {
  const accessibility = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(
    accessibility.violations.map(({ id, nodes }) => ({
      id,
      nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
    })),
  ).toEqual([]);
}

/** What TanStack Router writes to `history.state` for every entry it creates. */
const routerHistoryKeys = ["key", "__TSR_key", "__TSR_index", "__hashScrollIntoViewOptions"];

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
  // The router keeps its own navigation keys in history state; nothing else may be stored there.
  expect(Object.keys(snapshot.historyState ?? {}).filter((key) => !routerHistoryKeys.includes(key))).toEqual([]);
}

async function expectMobileTapTargets(page: Page, selector: string) {
  const width = page.viewportSize()?.width ?? 1440;
  if (width >= 640) return;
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
  test("renders the recorded outcome as given, validates payload shape and roster, and refuses untrusted OAuth URLs", () => {
    expect(decodeGoogleLatestRun(googleLatestReply(null, "not_configured"))).toEqual({
      latest: null,
      health: "not_configured",
    });
    expect(decodeGoogleLatestRun(googleLatestReply(completePassedRun, "verified")).latest?.receipt.check.outcome).toBe("passed");
    expect(decodeGoogleLatestRun(googleLatestReply(completeFailedRun, "verified")).latest?.receipt.check.outcome).toBe("failed");
    expect(decodeGoogleLatestRun(googleLatestReply(incompleteScopeDeniedRun, "degraded")).latest?.receipt.coverage).toBe("incomplete");

    // The recorded outcome is the server's verdict: the browser renders it without re-deriving it,
    // whatever the observed flags say.
    const disagreeingOutcome = decodeGoogleLatestRun({
      ...verifiedHealth,
      latest: {
        ...completeFailedRun,
        receipt: {
          ...completeFailedRun.receipt,
          check: { ruleVersion: GOOGLE_DIRECTORY_RULE_VERSION, outcome: "passed" },
        },
      },
    });
    expect(disagreeingOutcome.latest?.receipt.check.outcome).toBe("passed");
    expect(
      decodeGoogleLatestRun({
        ...verifiedHealth,
        latest: {
          ...incompleteScopeDeniedRun,
          receipt: {
            ...incompleteScopeDeniedRun.receipt,
            check: { ruleVersion: GOOGLE_DIRECTORY_RULE_VERSION, outcome: "failed" },
          },
        },
      }).latest?.receipt.check.outcome,
    ).toBe("failed");

    // The payload shape and the selected roster are still validated
    expect(() =>
      decodeGoogleLatestRun({
        ...verifiedHealth,
        latest: {
          ...incompleteScopeDeniedRun,
          receipt: {
            ...incompleteScopeDeniedRun.receipt,
            observations: [completePassedRun.receipt.observations[0]],
          },
        },
      }),
    ).toThrow();
    expect(() =>
      decodeGoogleLatestRun({
        ...verifiedHealth,
        latest: {
          ...completePassedRun,
          receipt: {
            ...completePassedRun.receipt,
            observations: [
              completePassedRun.receipt.observations[0],
              { ...completePassedRun.receipt.observations[1], id: "999999999999999999999" },
            ],
          },
        },
      }),
    ).toThrow();
    expect(() =>
      decodeGoogleLatestRun({
        ...verifiedHealth,
        latest: {
          ...completePassedRun,
          receipt: {
            ...completePassedRun.receipt,
            check: { ruleVersion: "other-rule@1", outcome: "passed" },
          },
        },
      }),
    ).toThrow();
    expect(() =>
      decodeGoogleLatestRun({
        ...verifiedHealth,
        latest: {
          ...completePassedRun,
          receipt: {
            ...completePassedRun.receipt,
            check: { ruleVersion: GOOGLE_DIRECTORY_RULE_VERSION, outcome: "certified" },
          },
        },
      }),
    ).toThrow();

    // Reject my_customer alias and invalid run IDs
    expect(() =>
      decodeGoogleLatestRun({
        ...verifiedHealth,
        latest: {
          ...completePassedRun,
          id: "0",
        },
      }),
    ).toThrow();
    expect(() =>
      decodeGoogleLatestRun({
        ...verifiedHealth,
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

test.describe("Google Workspace latest-run contract", () => {
  test("mocks and decoder carry exactly the properties the API contract declares", () => {
    expect(Object.keys(googleLatestReply(null, "verified")).sort()).toEqual(contractProperties("GoogleLatestRun"));
    for (const run of [completePassedRun, completeFailedRun, incompleteScopeDeniedRun]) {
      expect(Object.keys(run).sort()).toEqual(contractProperties("GoogleRecordedRun"));
    }

    // Every connection health the API can state is accepted, with and without a recorded run.
    for (const health of contractValues("ConnectorHealth")) {
      expect(decodeGoogleLatestRun({ latest: null, health })).toEqual({ latest: null, health });
      expect(decodeGoogleLatestRun({ latest: completePassedRun, health }).health).toBe(health);
    }
    expect(decodeGoogleLatestRun(googleLatestReply(incompleteScopeDeniedRun, "degraded")).latest?.checkId).toBeNull();
    expect(decodeGoogleLatestRun(googleLatestReply(completePassedRun, "verified")).latest?.checkId).toBe(
      "check-northwind-google-41",
    );
  });

  test("refuses a reply that leaves out the latest run or the health, or states a health the API does not define", () => {
    expect(() => decodeGoogleLatestRun({ health: "verified" })).toThrow();
    expect(() => decodeGoogleLatestRun({ latest: null })).toThrow();
    expect(() => decodeGoogleLatestRun({ latest: null, health: "healthy" })).toThrow();
    expect(() => decodeGoogleLatestRun({ latest: null, health: null })).toThrow();
    const { checkId: _omitted, ...runWithoutCheckId } = completePassedRun;
    expect(() => decodeGoogleLatestRun({ latest: runWithoutCheckId, health: "verified" })).toThrow();
    expect(() => decodeGoogleLatestRun({ latest: { ...completePassedRun, checkId: 41 }, health: "verified" })).toThrow();
  });
});

test.describe("Google Workspace Directory operator screen", () => {
  test("an operator reaches Google Workspace from Connectors, and reviewer, tester and participant are blocked with zero connector reads", { tag: "@matrix" }, async ({
    page,
  }) => {
    let activeAccess: WorkspaceAccess = operatorAccess;
    let connectorRequests = 0;

    await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/overview", (route) =>
      route.fulfill({ json: buildOverview(activeAccess) }),
    );
    await routeChecks(page, (route) =>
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
      return route.fulfill({ json: googleLatestReply(null, "not_configured") });
    });
    await routeGoogleStatus(page);
    await page.route(/\/api\/connectors\/inventory$/, (route) =>
      route.fulfill({ json: { access: operatorAccess, connectors: [] } }));

    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();
    const opNav = await openNavigation(page);
    await expect(opNav.getByRole("link", { name: "Google Workspace", exact: true })).toHaveCount(0);
    await opNav.getByRole("link", { name: "Connectors", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Connectors", exact: true, level: 1 })).toBeVisible();
    const gwsLink = page.getByRole("table", { name: "Connectors" }).getByRole("link", { name: "Google Workspace", exact: true });
    await expect(gwsLink).toBeVisible();
    await gwsLink.click();

    await expect(page).toHaveURL("/google-workspace");
    const header = pageHeader(page);
    const breadcrumbs = header.getByRole("navigation", { name: "Connector navigation", exact: true });
    await expect(breadcrumbs.getByRole("link", { name: "Connectors", exact: true })).toHaveAttribute("href", "/connectors");
    await expect(
      header.getByRole("heading", { name: "Google Workspace", exact: true, level: 1 }),
    ).toBeVisible();
    await expect(header.getByText(/What Open Compliance reads from Google Workspace.*\.$/)).toBeVisible();
    await expect(page.getByRole("region", { name: "Tests", exact: true })).toContainText("Not run");
    await expect(page.getByRole("heading", { name: "No collection yet" })).toHaveCount(0);
    expect(connectorRequests).toBeGreaterThanOrEqual(1);
    const connectButtons = page.getByRole("button", { name: "Connect Google Workspace", exact: true });
    await expect(connectButtons).toHaveCount(1);
    await expect(header.getByRole("button", { name: "Connect Google Workspace", exact: true })).toBeVisible();
    await expectMobileTapTargets(page, '[role="main"] button');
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
      await expect(page.getByRole("button", { name: /Connect Google Workspace|Run (now|again)/ })).toHaveCount(0);
      await expect(page.getByRole("link", { name: "Google Workspace", exact: true })).toHaveCount(0);
      if (nonOperator.role !== "participant") {
        const nav = await openNavigation(page);
        await expect(nav.getByRole("link", { name: "Google Workspace", exact: true })).toHaveCount(0);
        await closeCompactNavigation(page);
      }
      if (nonOperator.role === "reviewer") await expectZeroAxeViolations(page);
      await expectNoHorizontalOverflow(page);
    }
    expect(connectorRequests).toBe(0);

    // Demo workspace operator: shows NotSetUp with no setup variable names and zero connector reads
    activeAccess = demoOperatorAccess;
    await page.goto("/?view=google-workspace");
    const demoGroup = page.getByRole("group", { name: "Google Workspace", exact: true });
    await expectNotSetUp(demoGroup, { isOperator: true, isDemo: true });
    await expect(demoGroup).toContainText(/example workspace/i);
    await expect(demoGroup).toContainText(/scheduled collection/i);
    await expect(demoGroup).not.toContainText(/ask an operator/i);
    await expect(page.getByRole("button", { name: /Connect Google Workspace|Run (now|again)/ })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "No collection yet" })).toHaveCount(0);
    expect(await page.locator("body").innerText()).not.toMatch(/OPEN_COMPLIANCE_/);
    expect(connectorRequests).toBe(0);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("before Google Workspace is set up, shows one NotSetUp block with a Connectors breadcrumb, no empty collection state, and no server variable names", async ({
    page,
  }) => {
    let oidc = false;
    let statusConfigured = false;

    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc } }));
    await page.route("**/api/connectors/google-workspace/latest", (route) =>
      route.fulfill({ json: googleLatestReply(null, "not_configured") }),
    );
    await page.route("**/api/connectors/google-workspace/status", (route) =>
      statusConfigured
        ? route.fulfill({ json: googleStatusReply({ health: "not_configured" }) })
        : route.fulfill({ status: 404, json: { error: "google_workspace_not_configured" } }),
    );
    await page.route(/\/api\/connectors\/inventory$/, (route) =>
      route.fulfill({ json: { access: operatorAccess, connectors: [] } }),
    );

    const states: ReadonlyArray<{ label: string; oidc: boolean; statusConfigured: boolean }> = [
      { label: "OIDC off and server unconfigured", oidc: false, statusConfigured: false },
      { label: "OIDC on and server unconfigured", oidc: true, statusConfigured: false },
      { label: "OIDC off with server status present", oidc: false, statusConfigured: true },
    ];

    for (const state of states) {
      oidc = state.oidc;
      statusConfigured = state.statusConfigured;
      await page.goto("/google-workspace");

      const header = pageHeader(page);
      const heading = header.getByRole("heading", { name: "Google Workspace", exact: true, level: 1 });
      await expect(heading, state.label).toBeVisible();

      // Wait for the settled NotSetUp block before reading the page heading's id (WorkspacePending renders a transient h1).
      const group = page.getByRole("group", { name: "Google Workspace", exact: true });
      await expect(group, state.label).toHaveCount(1);
      await expectNotSetUp(group, { isOperator: true });
      const headingId = await heading.getAttribute("id");
      expect(headingId, `${state.label}: page h1 carries an id`).toBeTruthy();

      const breadcrumbs = header.getByRole("navigation", { name: "Connector navigation", exact: true });
      await expect(breadcrumbs.getByRole("link", { name: "Connectors", exact: true }), state.label)
        .toHaveAttribute("href", "/connectors");

      // Labelled by the page title without repeating it, and no duplicate header status.
      await expect(group, state.label).toHaveAttribute("aria-labelledby", headingId!);
      await expect(group.getByRole("heading"), state.label).toHaveCount(0);
      await expect(group.getByText("Google Workspace", { exact: true }), state.label).toHaveCount(0);
      await expect(header.locator(".oc-status-text"), state.label).toHaveCount(0);

      // No empty collection state, no facts strip, no setup guidance, and zero server variable names.
      await expect(page.getByRole("heading", { name: "No collection yet" }), state.label).toHaveCount(0);
      await expect(page.getByRole("region", { name: "Tests" }), state.label).toHaveCount(0);
      await expect(page.getByRole("region", { name: "Connection" }), state.label).toHaveCount(0);
      await expect(page.getByRole("region", { name: "Self-hosted setup" }), state.label).toHaveCount(0);
      await expect(page.getByRole("button", { name: /Connect Google Workspace|Run (now|again)/ }), state.label).toHaveCount(0);
      expect(await page.locator("body").innerText(), state.label).not.toMatch(/OPEN_COMPLIANCE_/);
      await expectZeroAxeViolations(page);
      await expectNoHorizontalOverflow(page);
    }

    // Breadcrumb navigates back to Connectors.
    await pageHeader(page)
      .getByRole("navigation", { name: "Connector navigation", exact: true })
      .getByRole("link", { name: "Connectors", exact: true })
      .click();
    await expect(page).toHaveURL("/connectors");
    await expect(page.getByRole("heading", { name: "Connectors", exact: true, level: 1 })).toBeVisible();
  });

  test("a refusal of the consent's completion comes back to this screen and says why", async ({ page }) => {
    await page.clock.install();
    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/connectors/google-workspace/latest", (route) =>
      route.fulfill({ json: googleLatestReply(completePassedRun, "verified") }),
    );
    await routeGoogleStatus(page);
    await routeInventory(page, operatorAccess, () => [connector("google_workspace")]);
    const toastAt = async (path: string) => {
      await page.goto(path);
      await expect(page).toHaveURL("/google-workspace");
      await expectOneToastOnly(page);
      const text = (await notifications(page).innerText()).trim();
      await dismissToasts(page);
      return text;
    };
    const unnamed = await toastAt("/google-workspace?consentError=unnamed_reason");
    const reasons = [
      "google_consent_cancelled",
      "invalid_google_consent",
      "google_exchange_failed",
      "google_disconnected",
      "google_session_ended",
      "google_role_not_allowed",
      "google_origin_refused",
    ];
    const said = new Set<string>();
    for (const reason of reasons) {
      const text = await toastAt(`/google-workspace?consentError=${reason}`);
      // Each refusal names its own reason, in words: never the generic answer, the code or a status.
      expect(text).not.toBe(unnamed);
      expect(text).not.toContain(reason);
      expect(text).not.toMatch(/\b[1-5]\d\d\b/);
      said.add(text);
    }
    expect(said.size).toBe(reasons.length);

    // The refusal toast stays visible after the URL is cleaned.
    await page.goto("/google-workspace?consentError=google_consent_cancelled");
    await expect(page).toHaveURL("/google-workspace");
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
    await page.clock.fastForward(500);
    await page.evaluate(
      () => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))),
    );
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
    const runAgain = pageHeader(page).getByRole("button", { name: "Run again", exact: true });
    await expect(runAgain).toBeVisible();
    await expect(runAgain).toBeEnabled();
  });

  test("turns off Run again and links to Connectors while Google Workspace is disconnected", { tag: "@narrow" }, async ({ page }) => {
    let item = connector("google_workspace");
    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/connectors/google-workspace/latest", (route) =>
      route.fulfill({ json: googleLatestReply(completePassedRun, "verified") }),
    );
    await routeGoogleStatus(page);
    const reads = await routeInventory(page, operatorAccess, () => [item]);
    const header = pageHeader(page);
    const runAgain = header.getByRole("button", { name: "Run again", exact: true });
    const link = page.getByRole("link", { name: "Open Connectors" });

    await page.goto("/?view=google-workspace");
    await expect(runAgain).toBeEnabled();
    await expect(link).toHaveCount(0);
    await expect(header.locator('[data-status-form="on"]')).toContainText("Connected");
    expect(reads()).toBe(1);

    item = disconnected("google_workspace");
    await page.reload();
    await expect(link).toHaveAttribute("href", "/connectors");
    const notice = page.getByRole("status").filter({ has: link });
    await expect(notice).toContainText("Priya Shah");
    await expect(notice.locator('time[datetime="2026-12-03T09:10:00Z"]')).toHaveCount(1);
    await expect(runAgain).toBeDisabled();
    // The inventory's disconnection replaces the last recorded health beside the title, as on Connectors.
    await expect(header.locator('[data-status-form="plain"]')).toContainText("Disconnected");
    await expect(header.locator('[data-status-form="on"]')).toHaveCount(0);
    await expect(fact(page, "Next run")).toHaveText("Stopped");
    await expect(page.getByRole("button", { name: "Export collection", exact: true })).toBeEnabled();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // A disconnected-connector refusal renders cleanly alongside the disconnected connector state.
    await page.goto("/google-workspace?consentError=google_disconnected");
    await expect(page).toHaveURL("/google-workspace");
    await expectOneToastOnly(page);
    const refusalText = (await notifications(page).innerText()).trim();
    expect(refusalText).not.toContain("google_disconnected");
    expect(refusalText).not.toMatch(/\b[1-5]\d\d\b/);
    await expect(link).toBeVisible();
    await expect(runAgain).toBeDisabled();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("shows NotSetUp with no server variable names when shared OIDC is off or consent start returns 404, while keeping retained runs exportable", { tag: ["@narrow", "@webkit"] }, async ({
    page,
  }) => {
    let oidcEnabled = false;
    const { body: exportedBody, sha256: exportedSha256 } = buildExportPayload(completePassedRun);

    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) =>
      route.fulfill({ json: { oidc: oidcEnabled } }),
    );
    await page.route("**/api/connectors/google-workspace/latest", (route) =>
      route.fulfill({ json: googleLatestReply(completePassedRun, "verified") }),
    );
    await page.route("**/api/connectors/google-workspace/start", (route) =>
      route.fulfill({ status: 404, json: { error: "not_found" } }),
    );
    await routeGoogleStatus(page);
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
    const sharedSignInGroup = page.getByRole("group", { name: "Shared sign-in", exact: true });
    await expectNotSetUp(sharedSignInGroup, { isOperator: true });
    await expect(page.getByRole("button", { name: /Connect Google Workspace|Run (now|again)/ })).toHaveCount(0);
    // Connection health is the API's recorded fact; NotSetUp explains why a new collection cannot start.
    await expect(pageHeader(page).getByText("Connected", { exact: true })).toBeVisible();

    // No self-hosted setup guidance or server variable names appear on the page.
    await expect(page.getByRole("region", { name: "Self-hosted setup" })).toHaveCount(0);
    expect(await page.locator("body").innerText()).not.toMatch(/OPEN_COMPLIANCE_/);
    await expect(page.getByText(/verify-google-directory/)).toHaveCount(0);

    // Retained run remains readable and exportable even while consent start is disabled
    await expect(page.getByRole("button", { name: "Copy Google customer ID", exact: true })).toBeVisible();
    const downloadPromise = page.waitForEvent("download");
    const exportButton = page.getByRole("button", { name: "Export collection", exact: true });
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
    await expect(page.getByRole("button", { name: "Copy file fingerprint", exact: true })).toBeVisible();
    await expect(page.getByText(/verify-google-directory/)).toBeVisible();
    await expect(page.getByText(exportedSha256)).toHaveCount(0);
    // The toast only confirms the download; which file matched its fingerprint stays on the page.
    await dismissToasts(page);
    await expect(page.getByRole("main").getByRole("definition").filter({ hasText: GOOGLE_DIRECTORY_EXPORT_FILENAME })).toBeVisible();
    await expectZeroBrowserSecretOrConsentPersistence(page);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // Now enable shared OIDC, verify start 404 replaces Run again with NotSetUp while preserving the run
    oidcEnabled = true;
    await page.reload();
    const runAgainButton = pageHeader(page).getByRole("button", { name: "Run again", exact: true });
    await expect(runAgainButton).toBeVisible();
    await runAgainButton.click();
    await page.getByRole("button", { name: "Continue to Google", exact: true }).click();
    const newCollectionsGroup = page.getByRole("group", { name: "New collections", exact: true });
    await expectNotSetUp(newCollectionsGroup, { isOperator: true });
    await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
    expect(await page.locator("body").innerText()).not.toMatch(/OPEN_COMPLIANCE_/);
    await expect(runAgainButton).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Copy Google customer ID", exact: true })).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Export collection", exact: true }),
    ).toBeEnabled();
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("renders the server's recorded outcome and source coverage independently across Light and Dark modes", { tag: "@narrow" }, async ({
    page,
  }) => {
    let activeRun: NarrowedGoogleRecordedRun = completeFailedRun;

    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/connectors/google-workspace/latest", (route) =>
      route.fulfill({ json: googleLatestReply(activeRun, "verified") }),
    );
    await routeGoogleStatus(page);

    // 1. Complete coverage, failed outcome
    await page.goto("/?view=google-workspace");
    const run = page.getByRole("region", { name: "Tests", exact: true });
    const testsTable = run.getByRole("table", { name: "Google Workspace tests", exact: true });
    await expect(testsTable.getByRole("link", { name: "Super admin 2-Step Verification" }))
      .toHaveAttribute("href", /\/tests\?rule=google-workspace\.selected-super-admin-2sv/);
    await expect(run.getByText("Failed", { exact: true })).toBeVisible();
    await expect(run.getByText(/^Covered/)).toBeVisible();
    await expect(run.locator("time").first()).toHaveAttribute("dateTime", completeFailedRun.recordedAt);

    const observationsTable = page.getByRole("table", { name: "Selected accounts", exact: true });
    await expect(observationsTable).toBeVisible();
    await expect(observationsTable.getByRole("button", { name: "Copy Google user ID", exact: true })).toHaveCount(2);
    await expect(observationsTable.getByText("Not enforced", { exact: true })).toBeVisible();
    await expect(observationsTable.getByText("114509812345678901234")).toHaveCount(0);
    expect(await page.locator("body").innerText()).not.toMatch(/\d{4}-\d{2}-\d{2}|sha256:[0-9a-f]{64}/);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // 2. The recorded outcome is shown as the server gave it, even when the flags look different
    activeRun = {
      ...completeFailedRun,
      receipt: {
        ...completeFailedRun.receipt,
        check: { ruleVersion: GOOGLE_DIRECTORY_RULE_VERSION, outcome: "passed" },
      },
    };
    await page.reload();
    await expect(run.getByText("Passed", { exact: true })).toBeVisible();
    await expect(run.getByText("Failed", { exact: true })).toHaveCount(0);
    await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);

    // 3. Incomplete coverage keeps the recorded outcome and shows no partial observations
    activeRun = incompleteScopeDeniedRun;
    await page.reload();
    await expect(run.getByText(/^Not covered/)).toBeVisible();
    await expect(run.getByText("Insufficient evidence", { exact: true })).toBeVisible();
    await expect(run.getByText("Passed", { exact: true })).toHaveCount(0);
    await expect(page.getByText("scope_denied")).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Selected accounts", exact: true })).toBeVisible();
    await expect(page.getByRole("table", { name: "Selected accounts", exact: true })).toHaveCount(0);

    // Switch to Dark mode and verify contrast + zero overflow
    const nav = await openNavigation(page);
    await nav.getByRole("button", { name: "Operator", exact: true }).click();
    await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
    await page.getByRole("menuitemradio", { name: "Dark", exact: true }).click();
    await closeCompactNavigation(page);
    await expect(page.getByRole("main")).toHaveCSS("color-scheme", "dark");
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);
  });

  test("shows the connection health the API returns on its own, apart from the check result and coverage", async ({
    page,
  }) => {
    let reply = googleLatestReply(null, "not_configured");
    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/connectors/google-workspace/latest", (route) => route.fulfill({ json: reply }));
    await routeGoogleStatus(page, () => googleStatusReply({ health: reply.health }));

    const header = pageHeader(page);
    const loadError = page.getByRole("heading", { name: "Could not load Google Workspace", exact: true });

    // Not configured: no run yet, and the screen still loads.
    await page.goto("/?view=google-workspace");
    await expect(header.getByText("Not connected", { exact: true })).toBeVisible();
    await expect(page.getByRole("region", { name: "Tests", exact: true })).toContainText("Not run");
    await expect(page.getByRole("heading", { name: "No collection yet" })).toHaveCount(0);
    await expect(loadError).toHaveCount(0);
    await expectNoHorizontalOverflow(page);

    // A verified connection with a passed run: two separate facts.
    reply = googleLatestReply(completePassedRun, "verified");
    await page.reload();
    const run = page.getByRole("region", { name: "Tests", exact: true });
    await expect(header.getByText("Connected", { exact: true })).toBeVisible();
    await expect(run.getByText("Passed", { exact: true })).toBeVisible();
    await expect(run.getByText("Connected", { exact: true })).toHaveCount(0);
    await expect(loadError).toHaveCount(0);

    // A degraded connection does not change the recorded check result or coverage.
    reply = googleLatestReply(completePassedRun, "degraded");
    await page.reload();
    await expect(header.getByText("Needs attention", { exact: true })).toBeVisible();
    await expect(run.getByText("Passed", { exact: true })).toBeVisible();
    await expect(run.getByText(/^Covered/)).toBeVisible();

    // A revoked connection beside an incomplete collection: health, coverage and result stay separate.
    reply = googleLatestReply(incompleteScopeDeniedRun, "revoked");
    await page.reload();
    await expect(header.getByText("Needs attention", { exact: true })).toBeVisible();
    await expect(run.getByText(/^Not covered/)).toBeVisible();
    await expect(run.getByText("Insufficient evidence", { exact: true })).toBeVisible();
    await expect(loadError).toHaveCount(0);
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
      route.fulfill({ json: googleLatestReply(null, "configured") }),
    );
    await routeGoogleStatus(page, () => googleStatusReply({ health: "configured" }));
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
      pageHeader(page).getByRole("button", { name: "Connect Google Workspace", exact: true }),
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

    await pageHeader(page).getByRole("button", { name: "Connect Google Workspace", exact: true }).click();
    expect(startCalls).toBe(0);
    await page.getByRole("button", { name: "Continue to Google", exact: true }).click();
    await expect(page).toHaveURL(googleAuthUrl);
    expect(startCalls).toBe(1);
    await page.getByRole("link", { name: "Approve Directory read scope", exact: true }).click();
    await expect(
      page.getByRole("button", { name: "Collect selected admin evidence", exact: true }),
    ).toBeVisible();
    const formAction = await page.locator("form").getAttribute("action");
    expect(formAction).toBe("/api/connectors/google-workspace/complete");
    await expectZeroBrowserSecretOrConsentPersistence(page);
  });

  test("enforces 401 sign-in, 403 denied, 404 scope unavailable, and rejects 404/422/tampered exports before saving", { tag: "@narrow" }, async ({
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
        return route.fulfill({ json: googleLatestReply(completePassedRun, "verified") });
      }
      return route.fulfill({ status: latestMode, json: { error: "refused" } });
    });
    await routeGoogleStatus(page);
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
    const exportButton = page.getByRole("button", { name: "Export collection", exact: true });
    await expect(exportButton).toBeVisible();

    // 1. Export 404 -> collection not found
    exportMode = 404;
    await exportButton.click();
    await expect(
      page.getByRole("alert").filter({ hasText: "Collection not found" }),
    ).toBeVisible();

    // 2. Export 422 -> collection cannot be exported
    exportMode = 422;
    await exportButton.click();
    await expect(
      page.getByRole("alert").filter({ hasText: "This collection cannot be exported" }),
    ).toBeVisible();

    // 3. Tampered X-Content-SHA256 -> Export integrity check failed, zero browser downloads
    exportMode = "tampered_hash";
    await exportButton.click();
    await expect(
      page.getByRole("alert").filter({ hasText: "The download did not match its fingerprint" }),
    ).toBeVisible();
    await expect(page.getByText(validExport.sha256)).toHaveCount(0);

    // 4. Matching SHA-256 of foreign workspace bundle -> Export integrity check failed
    exportMode = "wrong_workspace";
    await exportButton.click();
    await expect(
      page.getByRole("alert").filter({ hasText: "The download did not match its fingerprint" }),
    ).toBeVisible();
    expect(downloadsTriggered).toBe(0);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // 5. Latest 404 -> Google Workspace unavailable
    latestMode = 404;
    await page.reload();
    const main = page.getByRole("main");
    const unavailableAlert = main.getByRole("alert").filter({ hasText: "Google Workspace is unavailable" });
    await expect(
      unavailableAlert.getByRole("heading", {
        name: "Google Workspace is unavailable",
        exact: true,
      }),
    ).toBeVisible();
    await expect(main.getByRole("button", { name: "Check again", exact: true })).toBeVisible();
    await expect(main.getByRole("button", { name: /dismiss|close/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Copy Google customer ID" })).toHaveCount(0);
    await expectZeroAxeViolations(page);
    await expectNoHorizontalOverflow(page);

    // 6. Latest 403 -> the shared refusal, the session kept (clears loaded evidence)
    latestMode = 403;
    await page.reload();
    await expect(
      page.getByRole("heading", { name: "View unavailable", exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("button", { name: "Copy Google customer ID" })).toHaveCount(0);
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
