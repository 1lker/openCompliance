import { expect, test, type Page } from "@playwright/test";
import { navigationToggle, railLink, readRailPages, showSection } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { ProcessingActivity, ProcessingActivitySummary } from "../src/processing-activities/types";
import {
  activeRailKey,
  pinnedFooterItem,
  resolvePinnedSettingsItem,
  resolveWorkflowNavGroups,
  workflowNavGroups,
} from "../src/workspace-nav";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
import { person } from "./support/people";
import { activeFramework, availableFrameworks, openCatalogueSection, previewFramework } from "./support/frameworkCatalogue";
import { rail, railFrames, railItem, recordRailFrames, routeRailWorkspace } from "./support/railLoad";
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
    items: ["controls", "frameworks", "policies", "assigned-policies", "risk-register", "vendors", "incidents", "changes", "access-reviews", "internal-audits", "privacy"],
  },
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
  "Access reviews",
  "Corrective actions",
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
  "Access reviews",
  "Corrective actions",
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

/** Every page the rail offers, section by section (each section's panel in turn), then Settings. */
async function readRailLinkLabels(page: Page): Promise<string[]> {
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav).toBeVisible();
  await expect(nav.getByRole("link", { name: "Open Compliance", exact: true })).toBeVisible();
  return readRailPages(nav);
}

/** The rail map as the panels list it: Home's panel names Home before My work. */
function asRailPages(labels: readonly string[]): string[] {
  expect(labels.slice(0, 2)).toEqual(["My work", "Home"]);
  return ["Home", "My work", ...labels.slice(2)];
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
  expect(scrollableNoPrivacy.length + (pinnedSettings ? 1 : 0)).toBe(18);

  const withPrivacy = resolveWorkflowNavGroups(fullOperator, "overview", { privacyActive: true });
  const scrollableWithPrivacy = withPrivacy.flatMap((group) => group.items.map((item) => item.label));
  expect(scrollableWithPrivacy).toEqual(EXPECTED_OPERATOR_SCROLLABLE_LABELS_WITH_PRIVACY);
  expect(scrollableWithPrivacy.length + (pinnedSettings ? 1 : 0)).toBe(19);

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
  expect(allKeys).not.toContain("people-joins");
  expect(activeRailKey("people-joins")).toBe("connectors");
});

test("role and capability subsets preserve exact group order, never expose dead Privacy links, and give external roles Settings", () => {
  expect(
    resolveWorkflowNavGroups(reviewer, "my-work").map((group) => ({
      id: group.id,
      items: group.items.map((item) => item.label),
    })),
  ).toEqual([
    { id: "primary", items: ["My work"] },
    { id: "evidence", items: ["Evidence", "Tests", "Vulnerabilities"] },
    { id: "program", items: ["Vendors", "Incidents", "Changes", "Corrective actions", "Privacy"] },
    { id: "audits", items: ["Audits"] },
  ]);
  expect(resolvePinnedSettingsItem(reviewer, "my-work")?.label).toBe("Settings");

  expect(
    resolveWorkflowNavGroups(tester, "my-work").map((group) => ({
      id: group.id,
      items: group.items.map((item) => item.label),
    })),
  ).toEqual([
    { id: "primary", items: ["My work"] },
    { id: "audits", items: ["Audits"] },
  ]);
  expect(resolvePinnedSettingsItem(tester, "my-work")?.label).toBe("Settings");

  expect(
    resolveWorkflowNavGroups(participant, "my-work").map((group) => ({
      id: group.id,
      items: group.items.map((item) => item.label),
    })),
  ).toEqual([
    { id: "primary", items: ["My work"] },
    { id: "program", items: ["Assigned policies", "Changes"] },
  ]);
  expect(resolvePinnedSettingsItem(participant, "my-work")?.label).toBe("Settings");

  // Pure contributor has no Privacy even when GDPR is active; Settings holds only AI assistants for them.
  expect(resolvePinnedSettingsItem(pureContributor, "my-work")?.label).toBe("Settings");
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

  // Control owner sees Connectors routed directly to /connectors/prowler-scans (selected on prowler-scans) and Privacy (DSR-admitted); Settings holds only AI assistants for them.
  const controlOwnerItems = resolveWorkflowNavGroups(controlOwner, "prowler-scans", { privacyActive: false })
    .flatMap((group) => group.items);
  const controlOwnerConnectors = controlOwnerItems.find((item) => item.key === "connectors");
  expect(controlOwnerConnectors?.href).toBe("/connectors/prowler-scans");
  expect(controlOwnerConnectors?.isSelected).toBe(true);
  expect(controlOwnerItems.map((item) => item.key)).toContain("privacy");
  expect(resolvePinnedSettingsItem(controlOwner, "controls")?.label).toBe("Settings");

  // Privacy is always shown and selected while actively viewing /privacy/* even when privacyActive is false.
  for (const activePrivacyView of ["data-subject-requests", "processing-activities"] as const) {
    const privacyItem = resolveWorkflowNavGroups(fullOperator, activePrivacyView, { privacyActive: false })
      .flatMap((group) => group.items)
      .find((item) => item.key === "privacy");
    expect(privacyItem?.isSelected, activePrivacyView).toBe(true);
  }
});

test("live operator rail renders 18 items with Settings pinned above the account dock, and toggles Privacy on GDPR activation", async ({ page }) => {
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
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav.getByRole("link", { name: "Settings", exact: true })).toBeVisible();

  const initialLabels = await readRailLinkLabels(page);
  expect(initialLabels).toEqual([...asRailPages(EXPECTED_OPERATOR_SCROLLABLE_LABELS_NO_PRIVACY), "Settings"]);
  expect(initialLabels).toHaveLength(18);

  // Activate GDPR on /frameworks -> Privacy immediately appears in the rail (19 items) without reload.
  await (await railLink(nav, "Frameworks")).click();
  await expect(page.getByRole("heading", { level: 1, name: "Frameworks", exact: true })).toBeVisible();

  const gdprCard = activeFramework(page, "GDPR");
  await previewFramework(page, "Privacy", "GDPR");
  await page.getByRole("dialog", { name: "GDPR", exact: true }).getByRole("button", { name: "Activate GDPR", exact: true }).click();
  const activateDialog = page.getByRole("alertdialog");
  await expect(activateDialog).toBeVisible();
  await activateDialog.getByRole("button", { name: /^Activate/ }).click();

  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
  const activeLabels = await readRailLinkLabels(page);
  expect(activeLabels).toEqual([...asRailPages(EXPECTED_OPERATOR_SCROLLABLE_LABELS_WITH_PRIVACY), "Settings"]);
  expect(activeLabels).toHaveLength(19);

  // Deactivate GDPR -> Privacy immediately disappears from the rail (back to 18 items) without reload.
  await gdprCard.getByRole("button", { name: "Actions for GDPR", exact: true }).click();
  await page.getByRole("menuitem", { name: "Deactivate", exact: true }).click();
  const deactivateDialog = page.getByRole("alertdialog");
  await expect(deactivateDialog).toBeVisible();
  await deactivateDialog.getByRole("button", { name: /^Deactivate/ }).click();

  await openCatalogueSection(page, "Privacy");
  await expect(availableFrameworks(page).getByRole("list", { name: "Privacy frameworks" }).getByRole("button", { name: "View GDPR", exact: true })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Program", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveCount(0);
  expect(await readRailLinkLabels(page)).toEqual([...asRailPages(EXPECTED_OPERATOR_SCROLLABLE_LABELS_NO_PRIVACY), "Settings"]);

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
  "19-item rail with privacy records keeps the active last item, Settings, and account dock reachable",
  { tag: "@matrix" },
  async ({ page }) => {
    const viewport = page.viewportSize() ?? { width: 1440, height: 1000 };
    const compact = viewport.width < 1024;
    if (viewport.width >= 768) {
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
      await navigationToggle(page).click();
      await expect(container).toBeVisible();
    } else {
      await expect(container).toBeVisible();
    }

    // The panel (or the drawer's list) shows Audits, the section of the current page.
    const trustLink = container.getByRole("link", { name: "Trust Center", exact: true });
    const settingsLink = container.getByRole("link", { name: "Settings", exact: true });
    const dock = container.locator(".workspace-rail-dock");

    await expect(trustLink).toHaveAttribute("aria-current", "page");
    await expect(settingsLink).toBeVisible();
    await expect(dock).toBeVisible();

    // Wait for async roster growth and Privacy insertion to settle.
    await expect.poll(async () => {
      return trustLink.evaluate((el, isCompactDrawer) => {
        const host = el.closest<HTMLElement>(
          isCompactDrawer ? ".astryx-mobile-nav-drawer, .workspace-more-sheet" : "nav.oc-two-tier",
        );
        if (!host) return null;
        let scroller: HTMLElement | null = el.parentElement;
        while (scroller && scroller !== host) {
          const overflowY = window.getComputedStyle(scroller).overflowY;
          if (overflowY === "auto" || overflowY === "scroll") break;
          scroller = scroller.parentElement;
        }
        if (!scroller || scroller === host) return null;

        const settingsEl = [...host.querySelectorAll<HTMLElement>("a[href]")].find(
          (link) => link.getAttribute("aria-label") === "Settings" || link.textContent?.trim() === "Settings",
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

    // Program, the longest section, holds Privacy once the records answer.
    await showSection(container, "Program");
    await expect(container.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
    await container.getByRole("link", { name: "Privacy", exact: true }).click({ trial: true });

    // Scrolling the list back to the top keeps Settings and the account dock pinned in place.
    const pinnedSettingsBox = await settingsLink.boundingBox();
    const pinnedDockBox = await dock.boundingBox();
    expect(pinnedSettingsBox).not.toBeNull();
    expect(pinnedDockBox).not.toBeNull();

    const controlsLink = container.getByRole("link", { name: "Controls", exact: true });
    await controlsLink.scrollIntoViewIfNeeded();
    await controlsLink.click({ trial: true });

    expect(await settingsLink.boundingBox()).toEqual(pinnedSettingsBox);
    expect(await dock.boundingBox()).toEqual(pinnedDockBox);
  },
);

test("live non-operator rails match exact role subsets, with Settings pinned for their AI assistants", async ({ page }) => {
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
    "Corrective actions",
    "Privacy",
    "Audits",
    "Settings",
  ]);

  // Tab runs through the panel's pages in order, then on to the rail's foot.
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await showSection(nav, "Program");
  await nav.getByRole("link", { name: "Changes", exact: true }).focus();
  await page.keyboard.press("Tab");
  await expect(nav.getByRole("link", { name: "Corrective actions", exact: true })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(nav.getByRole("link", { name: "Settings", exact: true })).toBeFocused();

  activeAccess = tester;
  await page.goto("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
  expect(await readRailLinkLabels(page)).toEqual(["My work", "Audits", "Settings"]);
});

const emptyActivitySummary: ProcessingActivitySummary = {
  totalActive: 0,
  controllerCount: 0,
  processorCount: 0,
  withoutLegalBasis: 0,
  withoutRetention: 0,
  overdueReview: 0,
  dueSoonReview: 0,
  neverReviewed: 0,
  dpiaRequiredPending: 0,
  dpiaCompleted: 0,
  allActiveReviewedWithinInterval: false,
};

function makeDsrListPayload(access: WorkspaceAccess, total: number) {
  return {
    access,
    canReadRequesterDetails: true,
    canManage: true,
    settings: { dueSoonDays: null, retentionDays: null, updatedAt: null },
    counts: {
      total,
      open: total,
      onTrack: total,
      dueSoon: 0,
      overdue: 0,
      closedOnTime: 0,
      closedLate: 0,
      eligibleForRetention: 0,
    },
    requests: [],
    total,
    nextBefore: null,
  };
}

function makeDsrDetailPayload(access: WorkspaceAccess, id: string, requesterRef: string) {
  const priya = person(operator.memberId, "Priya Shah");
  return {
    access,
    canReadRequesterDetails: true,
    canManage: true,
    settings: { dueSoonDays: 7, retentionDays: 365, updatedAt: null },
    request: {
      id,
      requesterRef,
      receivedOn: "2026-01-31",
      intakeChannel: "email",
      processingRole: "controller",
      requesterType: "customer_user",
      requestTypes: ["access"],
      summary: "Copy of account profile.",
      ownerMemberId: priya.id,
      owner: priya,
      identityVerificationStatus: "pending",
      identityVerificationMethod: null,
      identityVerifiedOn: null,
      initialDueOn: "2026-02-28",
      effectiveDueOn: "2026-02-28",
      extensionApplied: false,
      extensionMonths: 0,
      extensionReason: null,
      extensionNotifiedOn: null,
      extendedDueOn: null,
      extensionNoticeDueOn: "2026-02-28",
      deadlineRuleSummary: "One calendar month from receipt.",
      clockPaused: false,
      totalPausedDays: 0,
      pauses: [],
      activePause: null,
      queueState: "on_track",
      outcome: null,
      respondedOn: null,
      answeredLate: false,
      closedAt: null,
      anonymisedAt: null,
      art19Applicable: false,
      art19NoticeStatus: "not_applicable",
      art19RecipientsNote: null,
      art19NotifiedOn: null,
      thirdPartyRightsRedacted: false,
      refusalReason: null,
      refusalLegalBasis: null,
      responseEvidenceRef: null,
      effectiveDueOnAtClose: null,
      steps: {
        intakeDone: true,
        verificationDone: false,
        assessmentDone: false,
        executionDone: false,
        deliveryDone: false,
      },
      closedBy: null,
      anonymisedBy: null,
      createdBy: priya,
      updatedBy: priya,
      affectedSystems: [],
      events: [],
      createdAt: "2026-01-31T09:00:00Z",
      updatedAt: "2026-01-31T09:00:00Z",
    },
  };
}

function makeProcessingActivityRecord(overrides: Partial<ProcessingActivity> = {}): ProcessingActivity {
  const priya = person(operator.memberId, "Priya Shah");
  return {
    id: "102",
    revision: 1,
    change: "created",
    name: "Customer billing records",
    purpose: "Issue invoices and maintain statutory accounting records.",
    role: "controller",
    status: "active",
    legalBasis: "contract",
    legalBasisNotes: "Necessary to perform the customer subscription agreement.",
    controllerDetails: null,
    categoriesOfDataSubjects: ["Customers"],
    categoriesOfPersonalData: ["Name", "Email address"],
    specialCategories: false,
    largeScale: false,
    recipients: ["External accountant"],
    processors: [],
    thirdCountryTransfers: null,
    transferSafeguard: null,
    retentionPeriod: "7 years after contract termination",
    securityMeasures: [],
    systems: [],
    ownerMemberId: priya.id,
    ownerActive: true,
    owner: priya,
    reviewIntervalDays: 365,
    lastReviewedOn: "2026-06-01",
    lastReviewedAt: "2026-06-01T10:00:00Z",
    reviewNote: null,
    nextReviewDueOn: "2027-06-01",
    reviewState: "upcoming",
    overdue: false,
    dpiaStatus: "not_required",
    dpiaScreeningStale: false,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-01-10T09:00:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-01-10T09:00:00Z",
    ...overrides,
  };
}

async function spaNavigate(page: Page, href: string) {
  await page.evaluate((targetHref) => {
    const link = document.createElement("a");
    link.href = targetHref;
    link.textContent = "Navigate";
    document.body.append(link);
    link.click();
    link.remove();
  }, href);
}

async function mock19ItemDesktopRail(page: Page) {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, fullOperator);

  await page.route("**/api/session", (route) => route.fulfill({ json: fullOperator }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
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
  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        packs: [
          makePack("aicpa-soc2-security", "2017", "SOC 2 Security", true),
          makePack("eu-gdpr", "2016/679", "GDPR", false),
        ],
      },
    }),
  );
  await page.route("**/api/data-subject-requests*", (route) =>
    route.fulfill({ json: makeDsrListPayload(fullOperator, 1) }),
  );
  await page.route("**/api/example/roster", (route) =>
    route.fulfill({
      json: {
        workspaceId: fullOperator.workspaceId,
        members: [{ memberId: fullOperator.memberId, displayName: "Priya Shah", role: "operator" }],
      },
    }),
  );
}

/**
 * The section panel's list as it scrolls: whether it overflows, which group titles show with none of their pages
 * (stranded at the bottom edge), and for each named row whether it is wholly in view and takes its own clicks.
 */
function measurePanel(nav: ReturnType<Page["getByRole"]>, rows: readonly string[]) {
  return nav.evaluate((navEl, names) => {
    const scroller = navEl.querySelector<HTMLElement>(".oc-panel-scroll");
    if (!scroller) return null;
    const box = scroller.getBoundingClientRect();
    const stranded: string[] = [];
    for (const group of scroller.querySelectorAll<HTMLElement>('[role="group"]')) {
      const title = group.querySelector<HTMLElement>(".oc-panel-group-title");
      const firstLink = group.querySelector<HTMLElement>("a[href]");
      if (!title || !firstLink) continue;
      const titleBox = title.getBoundingClientRect();
      if (titleBox.bottom <= box.top || titleBox.top >= box.bottom) continue;
      const linkBox = firstLink.getBoundingClientRect();
      if (linkBox.top + linkBox.height / 2 >= box.bottom) stranded.push(title.textContent?.trim() ?? "unknown");
    }
    const links = [...scroller.querySelectorAll<HTMLElement>("a[href]")];
    const row = (name: string) => {
      const link = name === "current"
        ? scroller.querySelector<HTMLElement>('[aria-current="page"]')
        : links.find((candidate) => candidate.textContent?.trim() === name);
      if (!link) return "missing";
      const rect = link.getBoundingClientRect();
      const inView = rect.top >= box.top - 1 && rect.bottom <= box.bottom + 1;
      const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
      const trailingHit = document.elementFromPoint(rect.right - 8, rect.top + rect.height / 2);
      return inView && link.contains(hit) && link.contains(trailingHit) ? "in view" : "out of view";
    };
    return {
      overflows: scroller.scrollHeight > scroller.clientHeight + 1,
      stranded,
      rows: Object.fromEntries(names.map((name) => [name, row(name)])),
    };
  }, rows);
}

test(
  "desktop panel at 1440x900 lists the whole of Program with Privacy, and both Audits pages, without scrolling",
  { tag: "@webkit" },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await mock19ItemDesktopRail(page);

    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav.locator(".workspace-rail-dock").getByRole("button", { name: /Administrator, Compliance manager/ })).toBeVisible();

    await showSection(nav, "Program");
    await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
    await expect(nav.getByRole("button", { name: /^Scroll down to \d+ more navigation/ })).toHaveCount(0);
    await expect.poll(() => measurePanel(nav, ["Controls", "Privacy"])).toEqual({
      overflows: false,
      stranded: [],
      rows: { Controls: "in view", Privacy: "in view" },
    });

    await showSection(nav, "Audits");
    await expect.poll(() => measurePanel(nav, ["Audits", "Trust Center"])).toEqual({
      overflows: false,
      stranded: [],
      rows: { Audits: "in view", "Trust Center": "in view" },
    });
  },
);

test("desktop panel scrolls cleanly with no stranded group titles and no floating chip at laptop heights", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  await mock19ItemDesktopRail(page);

  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await showSection(nav, "Program");
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();

  // R8: no floating overflow chip covers the panel's rows, and no group title is stranded without its first page.
  for (const viewport of [
    { width: 1280, height: 720 },
    { width: 1366, height: 768 },
    { width: 1024, height: 768 },
    { width: 1728, height: 785 },
    { width: 1280, height: 560 },
  ]) {
    await page.setViewportSize(viewport);
    await expect(nav.getByRole("button", { name: /^Scroll down to \d+ more navigation/ })).toHaveCount(0);
    await expect.poll(async () => (await measurePanel(nav, []))?.stranded, `stranded titles at ${viewport.width}x${viewport.height}`).toEqual([]);
  }

  // On a short window the list scrolls, and scrolling it to the end reveals Privacy cleanly.
  await page.setViewportSize({ width: 1280, height: 560 });
  await expect.poll(async () => (await measurePanel(nav, []))?.overflows).toBe(true);
  await nav.locator(".oc-panel-scroll").evaluate((scroller) => {
    scroller.scrollTop = scroller.scrollHeight;
  });
  await expect.poll(() => measurePanel(nav, ["Privacy"])).toMatchObject({ stranded: [], rows: { Privacy: "in view" } });
  // The rail beside it keeps every section, Settings and the account in view.
  for (const name of ["Home", "Evidence", "Program", "Audits"]) {
    await nav.getByRole("button", { name, exact: true }).click({ trial: true });
  }
  await nav.getByRole("link", { name: "Settings", exact: true }).click({ trial: true });
});

test(
  "the panel brings the current page's row into view on a short window, and again when the window shortens",
  { tag: "@webkit" },
  async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 480 });
    await mock19ItemDesktopRail(page);

    await page.goto("/privacy/requests");
    await expect(page.getByRole("heading", { level: 1, name: "Privacy", exact: true })).toBeVisible();
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveAttribute("aria-current", "page");
    await expect.poll(() => measurePanel(nav, ["current"])).toEqual({ overflows: true, stranded: [], rows: { current: "in view" } });

    await nav.locator(".oc-panel-scroll").evaluate((scroller) => {
      scroller.scrollTop = 0;
    });
    await page.setViewportSize({ width: 1440, height: 440 });
    await expect.poll(() => measurePanel(nav, ["current"])).toMatchObject({ rows: { current: "in view" } });

    await spaNavigate(page, "/evidence");
    await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
    await expect(nav.getByRole("link", { name: "Evidence", exact: true })).toHaveAttribute("aria-current", "page");
    await expect.poll(() => measurePanel(nav, ["current"])).toMatchObject({ rows: { current: "in view" } });
  },
);

test(
  "collapsing the sidebar keeps the current section marked and its pages a menu away, and expanding brings the panel back",
  { tag: "@webkit" },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 560 });
    await mock19ItemDesktopRail(page);

    await page.goto("/trust-center");
    await expect(page.getByRole("heading", { level: 1, name: "Trust Center", exact: true })).toBeVisible();
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav.getByRole("link", { name: "Trust Center", exact: true })).toHaveAttribute("aria-current", "page");
    await expect.poll(() => measurePanel(nav, ["current"])).toMatchObject({ rows: { current: "in view" } });

    const collapse = nav.getByRole("button", { name: "Collapse sidebar", exact: true });
    await collapse.focus();
    await page.keyboard.press("Enter");
    const expand = nav.getByRole("button", { name: "Expand sidebar", exact: true });
    await expect(expand).toBeFocused();
    await expect(nav.locator(".oc-section-panel")).toHaveCount(0);

    // The Audits icon still marks the current section and opens its pages, the current one marked, from the keyboard.
    const audits = nav.getByRole("button", { name: "Audits", exact: true });
    await expect(audits).toHaveAttribute("aria-haspopup", "menu");
    await audits.click({ trial: true });
    await audits.focus();
    await page.keyboard.press("Enter");
    const menu = page.getByRole("menu", { name: "Audits", exact: true });
    await expect(menu).toBeVisible();
    await expect(menu.getByRole("menuitem", { name: "Trust Center", exact: true })).toHaveAttribute("aria-current", "page");
    await expect(menu.getByRole("menuitem", { name: "Audits", exact: true })).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(menu).toBeHidden();
    await expect(audits).toBeFocused();

    await expand.click();
    await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeFocused();
    await expect(nav.getByRole("link", { name: "Trust Center", exact: true })).toHaveAttribute("aria-current", "page");
    await expect.poll(() => measurePanel(nav, ["current"])).toMatchObject({ rows: { current: "in view" } });
  },
);

test("privacy-records background check waits for framework packs, skips active GDPR, and stops focus refetches once confirmed", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  let dsrRequests = 0;
  let activityRequests = 0;
  await page.route("**/api/data-subject-requests*", (route) => {
    dsrRequests += 1;
    return route.fulfill({ json: makeDsrListPayload(operator, 0) });
  });
  await page.route("**/api/processing-activities*", (route) => {
    activityRequests += 1;
    return route.fulfill({
      json: { access: operator, summary: emptyActivitySummary, activities: [], nextBefore: null },
    });
  });

  // 1. Shell-loads-packs route (/policies) with GDPR active: wait for packs, then issue zero privacy-record reads.
  let releasePacks!: () => void;
  let packsHeld = new Promise<void>((resolve) => { releasePacks = resolve; });
  let packsRequested!: () => void;
  let packsSeen = new Promise<void>((resolve) => { packsRequested = resolve; });
  let packsStatus = 200;
  let gdprActive = true;

  await page.route("**/api/framework-packs", async (route) => {
    packsRequested();
    await packsHeld;
    if (packsStatus !== 200) {
      return route.fulfill({ status: packsStatus, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        packs: [
          makePack("aicpa-soc2-security", "2017", "SOC 2 Security", true),
          makePack("eu-gdpr", "2016/679", "GDPR", gdprActive),
        ],
      },
    });
  });

  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });

  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await packsSeen;
  await page.waitForTimeout(50);
  expect(dsrRequests).toBe(0);
  expect(activityRequests).toBe(0);

  releasePacks();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
  await page.waitForTimeout(50);
  expect(dsrRequests).toBe(0);
  expect(activityRequests).toBe(0);

  // 2. Page-loads-packs route (/) with GDPR active: wait for Home's packs read, then issue zero privacy-record reads.
  packsHeld = new Promise<void>((resolve) => { releasePacks = resolve; });
  packsSeen = new Promise<void>((resolve) => { packsRequested = resolve; });

  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  await packsSeen;
  await page.waitForTimeout(50);
  expect(dsrRequests).toBe(0);
  expect(activityRequests).toBe(0);

  releasePacks();
  await showSection(nav, "Program");
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
  await page.waitForTimeout(50);
  expect(dsrRequests).toBe(0);
  expect(activityRequests).toBe(0);

  // The rail remembers Privacy for the next full load; forget it, so each step below shows what its own reads decide.
  const forgetRememberedRail = () => page.evaluate(() => {
    for (const key of Object.keys(window.localStorage)) {
      if (key.startsWith("open-compliance.rail:")) window.localStorage.removeItem(key);
    }
  });

  // 3. Fallback when /api/framework-packs fails: privacy-records read runs and surfaces Privacy when DSRs exist.
  await forgetRememberedRail();
  packsStatus = 500;
  packsHeld = Promise.resolve();
  await page.route("**/api/data-subject-requests*", (route) => {
    dsrRequests += 1;
    return route.fulfill({ json: makeDsrListPayload(operator, 1) });
  });
  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
  expect(dsrRequests).toBe(1);

  // 4. Once records are confirmed true, window focus past the 60 s stale window does not refetch DSRs.
  await forgetRememberedRail();
  await page.clock.install();
  packsStatus = 200;
  gdprActive = false;
  dsrRequests = 0;

  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
  expect(dsrRequests).toBe(1);

  await page.clock.fastForward("01:15");
  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  });
  await page.clock.runFor(200);
  expect(dsrRequests).toBe(1);
});

test("privacy-records check enforces workspace scope on DSR responses and preserves Privacy from retired activities and detail caches", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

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

  const otherWorkspace: WorkspaceAccess = {
    workspaceId: "other-workspace",
    memberId: "other-member",
    role: "operator",
  };

  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });

  // 1. Cross-workspace DSR list response is rejected by sameMemberScope and never leaks Privacy.
  let activityRequests = 0;
  let dsrResponded!: () => void;
  const dsrDone = new Promise<void>((resolve) => { dsrResponded = resolve; });
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
    dsrResponded();
    return route.fulfill({ json: makeDsrListPayload(otherWorkspace, 4) });
  });
  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    activityRequests += 1;
    return route.fulfill({
      json: { access: operator, summary: emptyActivitySummary, activities: [], nextBefore: null },
    });
  });

  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await dsrDone;
  await page.waitForTimeout(50);
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveCount(0);
  expect(activityRequests).toBe(0);

  // 2. Retired-only processing activity populates retiredPresence and keeps Privacy visible across SPA nav within 60 s.
  let hasRetiredActivity = false;
  const retiredActivity = makeProcessingActivityRecord({ id: "105", status: "retired", name: "Legacy CRM sync" });
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: makeDsrListPayload(operator, 0) }),
  );
  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    if (url.searchParams.get("status") === "retired" && hasRetiredActivity) {
      return route.fulfill({
        json: {
          access: operator,
          summary: emptyActivitySummary,
          activities: [retiredActivity],
          nextBefore: null,
        },
      });
    }
    return route.fulfill({
      json: { access: operator, summary: emptyActivitySummary, activities: [], nextBefore: null },
    });
  });

  const initialActivityRead = page.waitForResponse(/\/api\/processing-activities\?.*status=all/);
  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await initialActivityRead;
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveCount(0);

  hasRetiredActivity = true;
  const retiredCheck = page.waitForResponse(/\/api\/processing-activities\?.*status=retired/);
  await spaNavigate(page, "/privacy/processing-activities");
  await retiredCheck;
  await nav.getByRole("link", { name: "Policies", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();

  // 3. Directly viewed DSR detail keeps Privacy visible across SPA nav, while mismatched-scope detail does not.
  await page.route(/\/api\/data-subject-requests\/201(?:\?|$)/, (route) =>
    route.fulfill({ json: makeDsrDetailPayload(operator, "201", "DSR-2026-001") }),
  );
  await page.route(/\/api\/data-subject-requests\/202(?:\?|$)/, (route) =>
    route.fulfill({ json: makeDsrDetailPayload(otherWorkspace, "202", "DSR-2026-002") }),
  );
  await page.route(/\/api\/data-subject-requests\/20[12]\/events(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, events: [], nextBefore: null } }),
  );
  await page.route(/\/api\/data-subject-requests\/20[12]\/requester(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, dsrId: "201", requesterRef: "DSR-2026-001", anonymisedAt: null, requesterDetails: null },
    }),
  );

  const initialActivityRead2 = page.waitForResponse(/\/api\/processing-activities\?.*status=all/);
  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await initialActivityRead2;
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveCount(0);

  await spaNavigate(page, "/privacy/requests?request=202");
  await expect(page.getByRole("heading", { level: 1, name: /DSR-2026-002/ })).toBeVisible();
  await nav.getByRole("link", { name: "Policies", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveCount(0);

  await spaNavigate(page, "/privacy/requests?request=201");
  await expect(page.getByRole("heading", { level: 1, name: /DSR-2026-001/ })).toBeVisible();
  await nav.getByRole("link", { name: "Policies", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();

  // 4. Directly viewed Processing Activity detail keeps Privacy visible across SPA nav.
  const billingActivity = makeProcessingActivityRecord({ id: "102", name: "Customer billing records" });
  await page.route(/\/api\/processing-activities\/102(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, activity: billingActivity, latestScreening: null, latestDpia: null },
    }),
  );
  await page.route(/\/api\/processing-activities\/102\/.+/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [], screenings: [], records: [], nextBefore: null } }),
  );

  const initialActivityRead3 = page.waitForResponse(/\/api\/processing-activities\?.*status=all/);
  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await initialActivityRead3;
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveCount(0);

  await spaNavigate(page, "/privacy/processing-activities/102");
  await expect(page.getByRole("heading", { level: 1, name: "Customer billing records", exact: true })).toBeVisible();
  await nav.getByRole("link", { name: "Policies", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
});

test("a full load at 1440 draws the rail this device remembers before the packs and the roster answer, and it holds still in every frame", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const reads = await routeRailWorkspace(page);
  await recordRailFrames(page);

  // The first visit on this device learns which rail the member settles on. Program's panel holds Privacy.
  await page.goto("/controls");
  await expect(railItem(page, "Privacy")).toBeVisible();
  await expect(page.getByRole("button", { name: /^Priya Shah/ })).toBeVisible();

  // A full load draws that rail before the packs and the roster answer, and nothing moves once they do.
  reads.hold();
  await page.reload();
  await expect(railItem(page, "Frameworks")).toBeVisible();
  const answered = Promise.all([
    page.waitForResponse(/\/api\/framework-packs(?:\?|$)/),
    page.waitForResponse("**/api/example/roster"),
  ]);
  reads.release();
  await answered;
  await expect(page.getByRole("button", { name: /^Priya Shah/ })).toBeVisible();
  await expect(railItem(page, "Privacy")).toBeVisible();
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const frames = await railFrames(page);
  expect(frames, "the rail in every frame from the first paint to the settled page").toEqual([frames[0]]);
  expect(frames[0]).toContain("Privacy at ");
  await showSection(rail(page), "Audits");
  await expect(rail(page).getByRole("link", { name: "Trust Center", exact: true })).toBeVisible();
});
