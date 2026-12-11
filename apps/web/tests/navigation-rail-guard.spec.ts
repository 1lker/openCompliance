import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import {
  activeRailKey,
  pinnedFooterItem,
  resolvePinnedSettingsItem,
  resolveWorkflowNavGroups,
  workflowNavGroups,
} from "../src/workspace-nav";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
import { mockReadiness } from "./support/readiness";

type PackSummary = components["schemas"]["PackSummary"];

const fullOperator: WorkspaceAccess = {
  ...operator,
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
    { capability: "legal_hold", reach: "workspace" },
  ],
};

const administratorOnly: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "ada-lin",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
};

const complianceManager: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "sam-manager",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const privacyOnlyOperator: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "maya-dpo",
  role: "operator",
  presets: ["contributor"],
  capabilities: [{ capability: "privacy", reach: "workspace" }],
};

const controlOwner: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "omar-owner",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const pureContributor: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "sam-patel",
  role: "operator",
  presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};

const reviewer: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "daniel-okafor",
  role: "reviewer",
};

const tester: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "lena-novak",
  role: "tester",
};

const participant: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "nina-chen",
  role: "participant",
};

const CANONICAL_NAV_MAP = [
  { id: "primary", title: "Workspace", isHeaderHidden: true, items: ["my-work", "overview"] },
  { id: "evidence", title: "Evidence", isHeaderHidden: false, items: ["evidence", "tests", "connectors", "vulnerabilities"] },
  {
    id: "program",
    title: "Program",
    isHeaderHidden: false,
    items: ["controls", "frameworks", "policies", "assigned-policies", "risk-register", "vendors", "incidents", "changes"],
  },
  { id: "privacy", title: "Privacy", isHeaderHidden: false, items: ["privacy"] },
  { id: "audits", title: "Audits", isHeaderHidden: false, items: ["audits", "trust-center"] },
] as const;

const EXPECTED_OPERATOR_SCROLLABLE_LABELS_NO_PRIVACY = [
  "My work",
  "Home",
  "Evidence",
  "Tests",
  "Connectors",
  "Vulnerabilities",
  "Controls",
  "Frameworks",
  "Policies",
  "Risks",
  "Vendors",
  "Incidents",
  "Changes",
  "Audits",
  "Trust Center",
];

const EXPECTED_OPERATOR_SCROLLABLE_LABELS_WITH_PRIVACY = [
  "My work",
  "Home",
  "Evidence",
  "Tests",
  "Connectors",
  "Vulnerabilities",
  "Controls",
  "Frameworks",
  "Policies",
  "Risks",
  "Vendors",
  "Incidents",
  "Changes",
  "Privacy",
  "Audits",
  "Trust Center",
];

function makePack(
  framework: string,
  edition: string,
  name: string,
  active: boolean,
): PackSummary {
  return {
    origin: "shipped",
    framework,
    edition,
    name,
    sourceNote: "Identifiers only.",
    licenceNote: "Paraphrased titles.",
    requirementCount: 20,
    mappedRequirementCount: 0,
    active,
    activation: active
      ? { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-03T09:00:00Z" }
      : null,
    recorded: null,
  };
}

async function readRailLinkLabels(page: Page): Promise<string[]> {
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav).toBeVisible();
  const texts = (await nav.getByRole("link").allInnerTexts())
    .map((text) => text.trim())
    .filter(Boolean);
  expect(texts[0]).toBe("Open Compliance");
  return texts.slice(1);
}

test("workflowNavGroups and pinnedFooterItem match the canonical IAN-601 navigation map", () => {
  expect(
    workflowNavGroups.map((group) => ({
      id: group.id,
      title: group.title,
      isHeaderHidden: group.isHeaderHidden,
      items: [...group.items],
    })),
  ).toEqual(CANONICAL_NAV_MAP);

  expect(pinnedFooterItem).toBe("settings");

  const withoutPrivacy = resolveWorkflowNavGroups(fullOperator, "overview", { privacyActive: false });
  const pinnedSettings = resolvePinnedSettingsItem(fullOperator, "overview");
  expect(pinnedSettings?.label).toBe("Settings");
  expect(pinnedSettings?.href).toBe("/settings");

  const scrollableNoPrivacy = withoutPrivacy.flatMap((group) => group.items.map((item) => item.label));
  expect(scrollableNoPrivacy).toEqual(EXPECTED_OPERATOR_SCROLLABLE_LABELS_NO_PRIVACY);
  expect(scrollableNoPrivacy.length + (pinnedSettings ? 1 : 0)).toBe(16);

  const withPrivacy = resolveWorkflowNavGroups(fullOperator, "overview", { privacyActive: true });
  const scrollableWithPrivacy = withPrivacy.flatMap((group) => group.items.map((item) => item.label));
  expect(scrollableWithPrivacy).toEqual(EXPECTED_OPERATOR_SCROLLABLE_LABELS_WITH_PRIVACY);
  expect(scrollableWithPrivacy.length + (pinnedSettings ? 1 : 0)).toBe(17);

  const withPrivacyRecords = resolveWorkflowNavGroups(fullOperator, "overview", {
    privacyActive: false,
    hasPrivacyRecords: true,
  });
  expect(withPrivacyRecords.flatMap((group) => group.items.map((item) => item.label))).toEqual(
    EXPECTED_OPERATOR_SCROLLABLE_LABELS_WITH_PRIVACY,
  );

  // IAN-280 guard: Members and Program scope live under Settings, never in the outer rail.
  const allKeys = [...workflowNavGroups.flatMap((g) => g.items), pinnedFooterItem];
  expect(allKeys).not.toContain("members");
  expect(allKeys).not.toContain("program-scope");
  expect(allKeys).not.toContain("setup-check");
  expect(allKeys).not.toContain("iso27001-isms");
  expect(allKeys).not.toContain("applicability-statements");
  expect(allKeys).not.toContain("snyk");
  expect(activeRailKey("snyk")).toBe("connectors");
});

test("role and capability subsets preserve exact group order and never expose dead Privacy or Settings links", () => {
  expect(
    resolveWorkflowNavGroups(reviewer, "my-work").map((group) => ({
      id: group.id,
      items: group.items.map((item) => item.label),
    })),
  ).toEqual([
    { id: "primary", items: ["My work"] },
    { id: "evidence", items: ["Evidence", "Tests", "Vulnerabilities"] },
    { id: "program", items: ["Vendors", "Incidents", "Changes"] },
    { id: "privacy", items: ["Privacy"] },
    { id: "audits", items: ["Audits"] },
  ]);
  expect(resolvePinnedSettingsItem(reviewer, "my-work")).toBeUndefined();

  expect(
    resolveWorkflowNavGroups(tester, "my-work").map((group) => ({
      id: group.id,
      items: group.items.map((item) => item.label),
    })),
  ).toEqual([
    { id: "primary", items: ["My work"] },
    { id: "audits", items: ["Audits"] },
  ]);
  expect(resolvePinnedSettingsItem(tester, "my-work")).toBeUndefined();

  expect(
    resolveWorkflowNavGroups(participant, "my-work").map((group) => ({
      id: group.id,
      items: group.items.map((item) => item.label),
    })),
  ).toEqual([
    { id: "primary", items: ["My work"] },
    { id: "program", items: ["Assigned policies", "Changes"] },
  ]);
  expect(resolvePinnedSettingsItem(participant, "my-work")).toBeUndefined();

  // Pure contributor has neither Settings nor Privacy even when GDPR is active.
  expect(resolvePinnedSettingsItem(pureContributor, "my-work")).toBeUndefined();
  expect(
    resolveWorkflowNavGroups(pureContributor, "my-work", { privacyActive: true })
      .flatMap((group) => group.items.map((item) => item.key)),
  ).not.toContain("privacy");

  // Administrator-only lacks frameworkCounts (cannot read /api/framework-packs) but is admitted to DSRs -> Privacy shows, Settings pinned.
  expect(resolvePinnedSettingsItem(administratorOnly, "setup-check")?.label).toBe("Settings");
  expect(
    resolveWorkflowNavGroups(administratorOnly, "setup-check", { privacyActive: false })
      .flatMap((group) => group.items.map((item) => item.key)),
  ).toContain("privacy");

  // Compliance manager gets Connectors routed directly to /connectors/coverage and Settings pinned at foot.
  const cmConnectors = resolveWorkflowNavGroups(complianceManager, "connector-coverage", { privacyActive: false })
    .flatMap((group) => group.items)
    .find((item) => item.key === "connectors");
  expect(cmConnectors?.href).toBe("/connectors/coverage");
  expect(resolvePinnedSettingsItem(complianceManager, "program-scope")?.label).toBe("Settings");

  // Privacy-only operator sees Privacy in the rail even without frameworkCounts / privacyActive.
  const privacyOnlyKeys = resolveWorkflowNavGroups(privacyOnlyOperator, "data-subject-requests", { privacyActive: false })
    .flatMap((group) => group.items.map((item) => item.key));
  expect(privacyOnlyKeys).toContain("privacy");

  // Control owner sees Connectors routed directly to /connectors/prowler-scans (selected on prowler-scans) and Privacy (DSR-admitted), with no Settings.
  const controlOwnerItems = resolveWorkflowNavGroups(controlOwner, "prowler-scans", { privacyActive: false })
    .flatMap((group) => group.items);
  const controlOwnerConnectors = controlOwnerItems.find((item) => item.key === "connectors");
  expect(controlOwnerConnectors?.href).toBe("/connectors/prowler-scans");
  expect(controlOwnerConnectors?.isSelected).toBe(true);
  expect(controlOwnerItems.map((item) => item.key)).toContain("privacy");
  expect(resolvePinnedSettingsItem(controlOwner, "controls")).toBeUndefined();

  // Privacy is always shown and selected while actively viewing /privacy/* even when privacyActive is false.
  for (const activePrivacyView of ["data-subject-requests", "processing-activities"] as const) {
    const privacyItem = resolveWorkflowNavGroups(fullOperator, activePrivacyView, { privacyActive: false })
      .flatMap((group) => group.items)
      .find((item) => item.key === "privacy");
    expect(privacyItem?.isSelected, activePrivacyView).toBe(true);
  }
});

test("live operator rail renders 16 items with Settings pinned above the account dock, and toggles Privacy on GDPR activation", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  let gdprActive = false;
  const currentPacks = () => [
    makePack("aicpa-soc2-security", "2017", "SOC 2 Security", true),
    makePack("eu-gdpr", "2016/679", "GDPR", gdprActive),
    makePack("uk-gdpr", "2018", "UK GDPR", false),
    makePack("tr-kvkk", "6698", "KVKK", false),
  ];

  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({ json: { access: operator, packs: currentPacks() } }),
  );
  await page.route("**/api/framework-packs/shipped/eu-gdpr/2016%2F679/activation", (route) => {
    const body = route.request().postDataJSON() as { active?: boolean };
    gdprActive = Boolean(body.active);
    return route.fulfill({
      json: { access: operator, pack: makePack("eu-gdpr", "2016/679", "GDPR", gdprActive) },
    });
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

  const initialLabels = await readRailLinkLabels(page);
  expect(initialLabels).toEqual([...EXPECTED_OPERATOR_SCROLLABLE_LABELS_NO_PRIVACY, "Settings"]);
  expect(initialLabels).toHaveLength(16);

  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav.getByRole("link", { name: "Settings", exact: true })).toBeVisible();

  // Activate GDPR on /frameworks -> Privacy immediately appears in the rail (17 items) without reload.
  await nav.getByRole("link", { name: "Frameworks", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Frameworks", exact: true })).toBeVisible();

  const gdprRow = page.getByRole("row").filter({ has: page.getByRole("link", { name: "GDPR", exact: true }) });
  await gdprRow.getByRole("button", { name: "Activate GDPR", exact: true }).click();
  const activateDialog = page.getByRole("alertdialog");
  await expect(activateDialog).toBeVisible();
  await activateDialog.getByRole("button", { name: /^Activate/ }).click();

  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
  const activeLabels = await readRailLinkLabels(page);
  expect(activeLabels).toEqual([...EXPECTED_OPERATOR_SCROLLABLE_LABELS_WITH_PRIVACY, "Settings"]);
  expect(activeLabels).toHaveLength(17);

  // Deactivate GDPR -> Privacy immediately disappears from the rail (back to 16 items) without reload.
  await gdprRow.getByRole("button", { name: "Actions for GDPR", exact: true }).click();
  await page.getByRole("menuitem", { name: "Deactivate", exact: true }).click();
  const deactivateDialog = page.getByRole("alertdialog");
  await expect(deactivateDialog).toBeVisible();
  await deactivateDialog.getByRole("button", { name: /^Deactivate/ }).click();

  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveCount(0);
  expect(await readRailLinkLabels(page)).toEqual([...EXPECTED_OPERATOR_SCROLLABLE_LABELS_NO_PRIVACY, "Settings"]);

  // Direct navigation to /privacy/requests while GDPR is inactive still shows Privacy selected in the outer rail.
  await page.goto("/privacy/requests");
  await expect(page.getByRole("heading", { level: 1, name: "Privacy", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveAttribute("aria-current", "page");

  // Processing activities alone (0 DSRs, GDPR inactive) also keep Privacy visible in the rail.
  await page.route("**/api/processing-activities*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        summary: {
          totalActive: 1,
          controllerCount: 1,
          processorCount: 0,
          withoutLegalBasis: 0,
          withoutRetention: 0,
          overdueReview: 0,
          dueSoonReview: 0,
          neverReviewed: 0,
          dpiaRequiredPending: 0,
          dpiaCompleted: 0,
          allActiveReviewedWithinInterval: true,
        },
        activities: [],
        nextBefore: null,
      },
    }),
  );
  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
});

test(
  "17-item rail with privacy records keeps the active last item, Settings, and account dock reachable",
  { tag: "@matrix" },
  async ({ page }) => {
    const viewport = page.viewportSize() ?? { width: 1440, height: 1000 };
    const compact = viewport.width < 1024;
    if (!compact) {
      await page.setViewportSize({ width: viewport.width, height: 900 });
    }

    await mockOperatorWorkspace(page);
    await mockReadiness(page, operator);

    let releaseAsyncRailData!: () => void;
    const asyncRailData = new Promise<void>((resolve) => {
      releaseAsyncRailData = resolve;
    });

    await page.route("**/api/framework-packs", (route) =>
      route.fulfill({
        json: {
          access: operator,
          packs: [
            makePack("aicpa-soc2-security", "2017", "SOC 2 Security", true),
            makePack("eu-gdpr", "2016/679", "GDPR", false),
          ],
        },
      }),
    );
    await page.route("**/api/data-subject-requests*", async (route) => {
      await asyncRailData;
      return route.fulfill({
        json: {
          access: operator,
          canReadRequesterDetails: true,
          canManage: true,
          settings: { dueSoonDays: null, retentionDays: null, updatedAt: null },
          counts: {
            total: 1,
            open: 1,
            onTrack: 0,
            dueSoon: 0,
            overdue: 1,
            closedOnTime: 0,
            closedLate: 0,
            eligibleForRetention: 0,
          },
          requests: [],
          total: 1,
          nextBefore: null,
        },
      });
    });
    await page.route("**/api/example/roster", async (route) => {
      await asyncRailData;
      return route.fulfill({
        json: {
          workspaceId: operator.workspaceId,
          members: [
            { memberId: operator.memberId, displayName: "Priya Shah", role: "operator" },
          ],
        },
      });
    });

    await page.goto("/trust-center");
    await expect(page.getByRole("heading", { level: 1, name: "Trust Center", exact: true })).toBeVisible();
    releaseAsyncRailData();

    const container = compact
      ? page.getByRole("dialog", { name: "Navigation", exact: true })
      : page.getByRole("navigation", { name: "Workspace navigation", exact: true });

    if (compact) {
      await page.getByRole("button", { name: "Open navigation", exact: true }).click();
      await expect(container).toBeVisible();
    } else {
      await expect(container).toBeVisible();
    }

    await expect(container.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
    const trustLink = container.getByRole("link", { name: "Trust Center", exact: true });
    const settingsLink = container.getByRole("link", { name: "Settings", exact: true });
    const dock = container.locator(".workspace-rail-dock");

    await expect(trustLink).toHaveAttribute("aria-current", "page");
    await expect(settingsLink).toBeVisible();
    await expect(dock).toBeVisible();

    // Wait for async roster growth + Privacy insertion + RailSelectedItemAligner realignment to settle.
    await expect.poll(async () => {
      return trustLink.evaluate((el, isCompactDrawer) => {
        const host = isCompactDrawer
          ? document.querySelector<HTMLElement>(".astryx-mobile-nav-drawer")
          : document.querySelector<HTMLElement>("nav.workspace-sidebar");
        if (!host) return null;
        let scroller: HTMLElement | null = el.parentElement;
        while (scroller && scroller !== host) {
          const overflowY = window.getComputedStyle(scroller).overflowY;
          if (overflowY === "auto" || overflowY === "scroll") break;
          scroller = scroller.parentElement;
        }
        if (!scroller || scroller === host) return null;

        const settingsEl = [...host.querySelectorAll<HTMLElement>("a[href]")].find(
          (link) => link.textContent?.trim() === "Settings",
        );
        const dockEl = host.querySelector<HTMLElement>(".workspace-rail-dock");
        if (!settingsEl || !dockEl) return null;

        const scrollerRect = scroller.getBoundingClientRect();
        const trustRect = el.getBoundingClientRect();
        const settingsRect = settingsEl.getBoundingClientRect();
        const dockRect = dockEl.getBoundingClientRect();
        const hit = document.elementFromPoint(
          trustRect.left + trustRect.width / 2,
          trustRect.top + trustRect.height / 2,
        );
        const settingsHit = document.elementFromPoint(
          settingsRect.left + settingsRect.width / 2,
          settingsRect.top + settingsRect.height / 2,
        );
        return {
          trustInScroller: trustRect.top >= scrollerRect.top - 1 && trustRect.bottom <= scrollerRect.bottom + 1,
          trustAboveSettings: trustRect.bottom <= settingsRect.top + 1,
          trustHitsSelf: el.contains(hit),
          settingsInViewport: settingsRect.top >= 0 && settingsRect.bottom <= window.innerHeight + 1,
          settingsHitsSelf: settingsEl.contains(settingsHit),
          dockInViewport: dockRect.top >= 0 && dockRect.bottom <= window.innerHeight + 1,
        };
      }, compact);
    }).toEqual({
      trustInScroller: true,
      trustAboveSettings: true,
      trustHitsSelf: true,
      settingsInViewport: true,
      settingsHitsSelf: true,
      dockInViewport: true,
    });

    await trustLink.click({ trial: true });
    await settingsLink.click({ trial: true });

    // Scrolling the middle list back to the top keeps Settings and the account dock pinned in place.
    const pinnedSettingsBox = await settingsLink.boundingBox();
    const pinnedDockBox = await dock.boundingBox();
    expect(pinnedSettingsBox).not.toBeNull();
    expect(pinnedDockBox).not.toBeNull();

    const myWorkLink = container.getByRole("link", { name: "My work", exact: true });
    await myWorkLink.scrollIntoViewIfNeeded();
    await myWorkLink.click({ trial: true });

    expect(await settingsLink.boundingBox()).toEqual(pinnedSettingsBox);
    expect(await dock.boundingBox()).toEqual(pinnedDockBox);
  },
);

test("live non-operator rails omit Settings and match exact role subsets", async ({ page }) => {
  await mockOperatorWorkspace(page);
  let activeAccess: WorkspaceAccess = reviewer;
  await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        total: 0,
        passed: 0,
        failed: 0,
        insufficientEvidence: 0,
        tenantCount: 0,
        repositoryCount: 0,
        latestCheckedAt: null,
        recentChecks: [],
      },
    }),
  );
  await page.route("**/api/my-work*", (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        asOf: "2026-12-03T09:00:00Z",
        dueSoonDays: 7,
        asked: [],
        groups: {
          overdue: { total: 0, items: [], nextCursor: null },
          dueSoon: { total: 0, items: [], nextCursor: null },
          upcoming: { total: 0, items: [], nextCursor: null },
          waiting: { total: 0, items: [], nextCursor: null },
          noDate: { total: 0, items: [], nextCursor: null },
        },
      },
    }),
  );

  await page.goto("/");
  await expect(page).toHaveURL("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
  expect(await readRailLinkLabels(page)).toEqual([
    "My work",
    "Evidence",
    "Tests",
    "Vulnerabilities",
    "Vendors",
    "Incidents",
    "Changes",
    "Privacy",
    "Audits",
  ]);

  activeAccess = tester;
  await page.goto("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
  expect(await readRailLinkLabels(page)).toEqual(["My work", "Audits"]);
});
