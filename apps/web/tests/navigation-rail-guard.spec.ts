import { expect, test, type Page } from "@playwright/test";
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
        const host = el.closest<HTMLElement>(
          isCompactDrawer ? ".astryx-mobile-nav-drawer" : "nav.workspace-sidebar",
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

async function mock17ItemDesktopRail(page: Page) {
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

function measureActiveDesktopFadeClearance(nav: ReturnType<Page["getByRole"]>) {
  return nav.evaluate((navEl) => {
    const items = navEl.querySelector<HTMLElement>(".workspace-rail-items");
    let scroller: HTMLElement | null = items;
    while (scroller && scroller !== navEl) {
      const overflowY = window.getComputedStyle(scroller).overflowY;
      if (overflowY === "auto" || overflowY === "scroll") break;
      scroller = scroller.parentElement;
    }
    const selected = scroller?.querySelector<HTMLElement>('[aria-current="page"]') ?? null;
    const footerWrap = navEl.querySelector<HTMLElement>(".workspace-rail-footer")?.parentElement ?? null;
    if (!scroller || !selected || !footerWrap) return null;

    const scrollerRect = scroller.getBoundingClientRect();
    const itemRect = selected.getBoundingClientRect();
    const topFade = navEl.getAttribute("data-oc-rail-overflow-top") === "true"
      ? Number.parseFloat(window.getComputedStyle(navEl.firstElementChild!, "::after").height) || 0
      : 0;
    const bottomFade = navEl.getAttribute("data-oc-rail-overflow-bottom") === "true"
      ? Number.parseFloat(window.getComputedStyle(footerWrap, "::before").height) || 0
      : 0;
    const cueEl = navEl.querySelector<HTMLElement>(".workspace-rail-scroll-cue:not(.workspace-rail-scroll-cue-collapsed)");
    const cueRect = cueEl?.getBoundingClientRect() ?? null;
    const hit = document.elementFromPoint(
      itemRect.left + itemRect.width / 2,
      itemRect.top + itemRect.height / 2,
    );
    const trailingHit = document.elementFromPoint(
      itemRect.right - 8,
      itemRect.top + itemRect.height / 2,
    );
    return {
      overflowTop: navEl.getAttribute("data-oc-rail-overflow-top"),
      overflowBottom: navEl.getAttribute("data-oc-rail-overflow-bottom"),
      clearsTopFade: itemRect.top >= scrollerRect.top + topFade - 1,
      clearsBottomFade: itemRect.bottom <= scrollerRect.bottom - bottomFade + 1,
      clearsScrollCue: !cueRect || itemRect.bottom <= cueRect.top + 1,
      hitsSelf: selected.contains(hit),
      trailingHitsSelf: selected.contains(trailingHit),
    };
  });
}

test(
  "desktop 17-item rail fits at 1440x900 without overflow",
  { tag: "@webkit" },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await mock17ItemDesktopRail(page);

    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
    await expect(nav.locator(".workspace-rail-dock").getByText("Administrator, Compliance manager").first()).toBeVisible();

    const measureBottomVisibility = () =>
      nav.evaluate((navEl) => {
        const items = navEl.querySelector<HTMLElement>(".workspace-rail-items");
        let scroller: HTMLElement | null = items;
        while (scroller && scroller !== navEl) {
          const overflowY = window.getComputedStyle(scroller).overflowY;
          if (overflowY === "auto" || overflowY === "scroll") break;
          scroller = scroller.parentElement;
        }
        if (!scroller) return null;
        const scrollerRect = scroller.getBoundingClientRect();
        const trustLink = [...scroller.querySelectorAll<HTMLElement>("a[href]")].find(
          (link) => link.textContent?.trim() === "Trust Center",
        );
        const auditsLink = [...scroller.querySelectorAll<HTMLElement>("a[href]")].find(
          (link) => link.textContent?.trim() === "Audits",
        );
        const inView = (el: HTMLElement | undefined) => {
          if (!el) return false;
          const r = el.getBoundingClientRect();
          return r.top >= scrollerRect.top - 1 && r.bottom <= scrollerRect.bottom + 1;
        };
        return {
          overflowBottom: navEl.getAttribute("data-oc-rail-overflow-bottom"),
          auditsInView: inView(auditsLink),
          trustCenterInView: inView(trustLink),
        };
      });

    await expect.poll(measureBottomVisibility).toEqual({
      overflowBottom: null,
      auditsInView: true,
      trustCenterInView: true,
    });
    await expect(nav.getByRole("button", { name: /^Scroll down to \d+ more navigation/ })).toHaveCount(0);
  },
);

test("desktop 17-item rail shows accurate scroll cues with no stranded headings at laptop heights and moves focus on cue activation", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  await mock17ItemDesktopRail(page);

  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
  await expect.poll(() => nav.getAttribute("data-oc-rail-overflow-bottom")).toBe("true");

  const measureStrandedHeadings = () =>
    nav.evaluate((navEl) => {
      const items = navEl.querySelector<HTMLElement>(".workspace-rail-items");
      let scroller: HTMLElement | null = items;
      while (scroller && scroller !== navEl) {
        const overflowY = window.getComputedStyle(scroller).overflowY;
        if (overflowY === "auto" || overflowY === "scroll") break;
        scroller = scroller.parentElement;
      }
      const footerWrap = navEl.querySelector<HTMLElement>(".workspace-rail-footer")?.parentElement ?? null;
      if (!scroller || !footerWrap) return null;
      const scrollerRect = scroller.getBoundingClientRect();
      const bottomFade = Number.parseFloat(window.getComputedStyle(footerWrap, "::before").height) || 0;
      const stranded: string[] = [];
      for (const group of scroller.querySelectorAll<HTMLElement>('[role="group"]')) {
        const heading = group.querySelector<HTMLElement>(':scope > div:first-child:not([class*="visually"])');
        const firstLink = group.querySelector<HTMLElement>("a[href]");
        if (!heading || !firstLink) continue;
        const headingRect = heading.getBoundingClientRect();
        if (headingRect.bottom <= scrollerRect.top || headingRect.top >= scrollerRect.bottom) continue;
        const linkRect = firstLink.getBoundingClientRect();
        const linkClearsFadeStart = linkRect.top < scrollerRect.bottom - bottomFade;
        const linkMidVisible = linkRect.top + linkRect.height / 2 < scrollerRect.bottom;
        if (!linkClearsFadeStart || !linkMidVisible) {
          stranded.push(heading.textContent?.trim() ?? "unknown");
        }
      }
      return stranded;
    });

  // At 1280x720, Privacy is readable above the fold and only Audits + Trust Center sit below (2 more).
  const cue1280 = nav.getByRole("button", { name: "Scroll down to 2 more navigation items", exact: true });
  await expect(cue1280).toBeVisible();
  await expect.poll(measureStrandedHeadings).toEqual([]);

  // At 1366x768 and 1024x768, Audits is readable with no stranded heading and only Trust Center sits below (1 more).
  for (const viewport of [
    { width: 1366, height: 768 },
    { width: 1024, height: 768 },
  ]) {
    await page.setViewportSize(viewport);
    await expect(nav.getByRole("button", { name: "Scroll down to 1 more navigation item", exact: true })).toBeVisible();
    await expect.poll(measureStrandedHeadings).toEqual([]);
  }

  // Return to 1280x720 and activate the scroll cue via keyboard: focus moves to the first newly revealed link (Audits).
  await page.setViewportSize({ width: 1280, height: 720 });
  await expect(cue1280).toBeVisible();
  await cue1280.focus();
  await page.keyboard.press("Enter");
  await expect.poll(() =>
    nav.evaluate((navEl) => {
      const items = navEl.querySelector<HTMLElement>(".workspace-rail-items");
      let scroller: HTMLElement | null = items;
      while (scroller && scroller !== navEl) {
        const overflowY = window.getComputedStyle(scroller).overflowY;
        if (overflowY === "auto" || overflowY === "scroll") break;
        scroller = scroller.parentElement;
      }
      if (!scroller) return null;
      const scrollerRect = scroller.getBoundingClientRect();
      const trustLink = [...scroller.querySelectorAll<HTMLElement>("a[href]")].find(
        (link) => link.textContent?.trim() === "Trust Center",
      );
      const rect = trustLink?.getBoundingClientRect();
      return {
        overflowBottom: navEl.getAttribute("data-oc-rail-overflow-bottom"),
        trustCenterInView: Boolean(rect && rect.top >= scrollerRect.top - 1 && rect.bottom <= scrollerRect.bottom + 1),
      };
    }),
  ).toEqual({
    overflowBottom: null,
    trustCenterInView: true,
  });
  await expect(cue1280).toHaveCount(0);
  await expect(nav.getByRole("link", { name: "Audits", exact: true })).toBeFocused();
});

test("scroll cue drops its pending focus target once focus moves into main or a dialog", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  await mock17ItemDesktopRail(page);

  await page.goto("/frameworks");
  await expect(page.getByRole("heading", { level: 1, name: "Frameworks", exact: true })).toBeVisible();
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
  const cue1280 = nav.getByRole("button", { name: "Scroll down to 2 more navigation items", exact: true });
  await expect(cue1280).toBeVisible();

  const searchInput = page.getByRole("textbox", { name: "Search frameworks", exact: true });
  await expect(searchInput).toBeVisible();

  // 1. Activate the scroll cue and immediately move focus to <main> before the smooth scroll finishes:
  // the aligner must drop its pending target and never pull focus back out of <main>.
  await page.evaluate(() => {
    const cue = document.querySelector<HTMLButtonElement>('nav[aria-label="Workspace navigation"] .workspace-rail-scroll-cue');
    const mainInput = document.querySelector<HTMLInputElement>('[role="main"] input, main input');
    if (!cue || !mainInput) throw new Error("Expected rail scroll cue and main search input");
    cue.focus();
    cue.click();
    mainInput.focus();
  });

  await expect.poll(() => nav.getAttribute("data-oc-rail-overflow-bottom")).toBeNull();
  await expect(cue1280).toHaveCount(0);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(searchInput).toBeFocused();
  await expect(nav.getByRole("link", { name: "Audits", exact: true })).not.toBeFocused();

  // Reset the rail to the top so the cue reappears, then verify focus inside a dialog is never stolen
  // during cue scrolling or after the dialog closes and the rail scrolls again.
  await nav.evaluate((navEl) => {
    const items = navEl.querySelector<HTMLElement>(".workspace-rail-items");
    let scroller: HTMLElement | null = items;
    while (scroller && scroller !== navEl) {
      const overflowY = window.getComputedStyle(scroller).overflowY;
      if (overflowY === "auto" || overflowY === "scroll") break;
      scroller = scroller.parentElement;
    }
    if (scroller) {
      scroller.scrollTop = 0;
      scroller.dispatchEvent(new Event("scroll"));
    }
  });
  await expect(cue1280).toBeVisible();

  const importButton = page.getByRole("button", { name: "Import custom pack", exact: true });
  await page.evaluate(() => {
    const cue = document.querySelector<HTMLButtonElement>('nav[aria-label="Workspace navigation"] .workspace-rail-scroll-cue');
    const openDialogButton = [...document.querySelectorAll<HTMLButtonElement>("button")].find(
      (button) => button.textContent?.trim() === "Import custom pack",
    );
    if (!cue || !openDialogButton) throw new Error("Expected rail scroll cue and Import custom pack button");
    cue.focus();
    cue.click();
    openDialogButton.click();
  });

  const dialog = page.getByRole("dialog", { name: "Import custom pack", exact: true });
  await expect(dialog).toBeVisible();
  await expect.poll(() => nav.getAttribute("data-oc-rail-overflow-bottom")).toBeNull();
  await expect(cue1280).toHaveCount(0);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect.poll(() => dialog.evaluate((el) => el.contains(document.activeElement))).toBe(true);
  await expect(nav.getByRole("link", { name: "Audits", exact: true })).not.toBeFocused();

  // Closing the dialog returns focus to the opener in <main>; scrolling the rail afterwards must not steal focus.
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(importButton).toBeFocused();
  await nav.evaluate((navEl) => {
    const items = navEl.querySelector<HTMLElement>(".workspace-rail-items");
    let scroller: HTMLElement | null = items;
    while (scroller && scroller !== navEl) {
      const overflowY = window.getComputedStyle(scroller).overflowY;
      if (overflowY === "auto" || overflowY === "scroll") break;
      scroller = scroller.parentElement;
    }
    if (scroller) {
      scroller.scrollTop = 0;
      scroller.dispatchEvent(new Event("scroll"));
      scroller.scrollTop = scroller.scrollHeight;
      scroller.dispatchEvent(new Event("scroll"));
    }
  });
  await expect(importButton).toBeFocused();
});

test(
  "desktop 17-item rail clears scroll fades on aligned active items",
  { tag: "@webkit" },
  async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 720 });
    await mock17ItemDesktopRail(page);

    await page.goto("/privacy/requests");
    await expect(page.getByRole("heading", { level: 1, name: "Privacy", exact: true })).toBeVisible();
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toHaveAttribute("aria-current", "page");
    await expect(nav.locator(".workspace-rail-dock").getByText("Administrator, Compliance manager").first()).toBeVisible();

    await expect.poll(() => measureActiveDesktopFadeClearance(nav)).toEqual({
      overflowTop: "true",
      overflowBottom: "true",
      clearsTopFade: true,
      clearsBottomFade: true,
      clearsScrollCue: true,
      hitsSelf: true,
      trailingHitsSelf: true,
    });

    await page.setViewportSize({ width: 1440, height: 640 });
    await expect.poll(() => measureActiveDesktopFadeClearance(nav)).toEqual({
      overflowTop: "true",
      overflowBottom: "true",
      clearsTopFade: true,
      clearsBottomFade: true,
      clearsScrollCue: true,
      hitsSelf: true,
      trailingHitsSelf: true,
    });

    await spaNavigate(page, "/evidence");
    await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
    await expect.poll(() => measureActiveDesktopFadeClearance(nav)).toMatchObject({
      clearsTopFade: true,
      clearsBottomFade: true,
      clearsScrollCue: true,
      hitsSelf: true,
      trailingHitsSelf: true,
    });
  },
);

test(
  "desktop 17-item rail keeps live overflow cues attached across sidebar collapse",
  { tag: "@webkit" },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 560 });
    await mock17ItemDesktopRail(page);

    await page.goto("/trust-center");
    await expect(page.getByRole("heading", { level: 1, name: "Trust Center", exact: true })).toBeVisible();
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
    await expect(nav.locator(".workspace-rail-dock").getByText("Administrator, Compliance manager").first()).toBeVisible();

    await expect.poll(() => measureActiveDesktopFadeClearance(nav)).toEqual({
      overflowTop: "true",
      overflowBottom: null,
      clearsTopFade: true,
      clearsBottomFade: true,
      clearsScrollCue: true,
      hitsSelf: true,
      trailingHitsSelf: true,
    });

    await nav.locator(".rail-collapse-btn").click();
    await expect(page.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
    // Wait until Astryx finishes its collapse transition and removes any transient [inert] clone.
    await expect.poll(() =>
      page.evaluate(() => document.querySelectorAll("nav.workspace-sidebar").length),
    ).toBe(1);

    await expect.poll(() => measureActiveDesktopFadeClearance(nav)).toEqual({
      overflowTop: "true",
      overflowBottom: null,
      clearsTopFade: true,
      clearsBottomFade: true,
      clearsScrollCue: true,
      hitsSelf: true,
      trailingHitsSelf: true,
    });

    // Scrolling the live collapsed rail to the top must update live overflow edge attributes
    // and place the collapsed scroll cue below the scroller so it does not cover any icon.
    await nav.evaluate((navEl) => {
      const items = navEl.querySelector<HTMLElement>(".workspace-rail-items");
      let scroller: HTMLElement | null = items;
      while (scroller && scroller !== navEl) {
        const overflowY = window.getComputedStyle(scroller).overflowY;
        if (overflowY === "auto" || overflowY === "scroll") break;
        scroller = scroller.parentElement;
      }
      if (scroller) {
        scroller.scrollTop = 0;
        scroller.dispatchEvent(new Event("scroll"));
      }
    });

    await expect.poll(() =>
      nav.evaluate((navEl) => {
        const items = navEl.querySelector<HTMLElement>(".workspace-rail-items");
        let scroller: HTMLElement | null = items;
        while (scroller && scroller !== navEl) {
          const overflowY = window.getComputedStyle(scroller).overflowY;
          if (overflowY === "auto" || overflowY === "scroll") break;
          scroller = scroller.parentElement;
        }
        const cue = navEl.querySelector<HTMLElement>(".workspace-rail-scroll-cue-collapsed");
        const scrollerRect = scroller?.getBoundingClientRect();
        const cueRect = cue?.getBoundingClientRect();
        return {
          overflowTop: navEl.getAttribute("data-oc-rail-overflow-top"),
          overflowBottom: navEl.getAttribute("data-oc-rail-overflow-bottom"),
          cueBelowScroller: Boolean(scrollerRect && cueRect && cueRect.top >= scrollerRect.bottom - 1),
        };
      }),
    ).toEqual({
      overflowTop: null,
      overflowBottom: "true",
      cueBelowScroller: true,
    });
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
