import { expect, test, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import {
  deriveOperatorWorkflowStages,
  type WorkflowDerivationInput,
} from "../src/overview-workflow/workflowState";
import { resolveWorkflowNavGroups } from "../src/workspace-nav";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";

const coveredControls = {
  phase: "ready",
  scopeName: "Core settlement",
  currentEvidence: 3,
  earlierEvidenceOnly: 0,
  noEvidence: 0,
  earlierScopeOnly: 0,
  firstLinkedHref: "/controls?control=701&revision=2",
} as const;

function baseWorkflowInput(overrides: Partial<WorkflowDerivationInput> = {}): WorkflowDerivationInput {
  return {
    isDemoWorkspace: false,
    overview: {
      total: 4,
      passed: 4,
      failed: 0,
      insufficientEvidence: 0,
      tenantCount: 0, repositoryCount: 2,
      latestCheckedAt: "2026-12-03T09:00:00Z",
      recentChecks: [
        {
          id: "chk-1",
          title: "Change approval",
          repository: "acme/core",
          checkedAt: "2026-12-03T09:00:00Z",
          status: "passed",
        },
      ],
    },
    coverage: {
      phase: "ready",
      scopeStatus: "recorded",
      repository: "acme/core",
      freshness: "current",
      lastWindowComplete: true,
      hasCheckpoint: true,
    },
    schedule: {
      phase: "ready",
      configured: true,
      enabled: true,
      requiresScopeRefresh: false,
    },
    overdue: {
      phase: "ready",
      scope: "mine",
      totalOverdue: 0,
    },
    scopedControls: {
      ...coveredControls,
      currentCheckOutcomes: { passed: 3, failed: 0, insufficientEvidence: 0 },
    },
    exceptions: {
      phase: "ready",
      pending: 0,
      approved: 0,
    },
    remediation: {
      phase: "ready",
      openTasks: 0,
      totalTasksShown: 0,
    },
    ...overrides,
  };
}

test.describe("Workflow navigation and path derivations", () => {
  test("groups operator, demo-operator, reviewer, and tester navigation links by workflow", () => {
    const opGroups = resolveWorkflowNavGroups(
      { workspaceId: "alpha", memberId: "op", role: "operator" },
      "overview",
    );
    expect(opGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Your work", keys: ["my-work"] },
      {
        title: "Monitoring & evidence",
        keys: [
          "overview", "evidence", "github", "google-workspace", "google-cloud", "slack", "email-domains", "azure", "aws", "connectors",
          "connector-coverage", "tests",
        ],
      },
      {
        title: "Controls & governance",
        keys: [
          "controls", "program-scope", "risk-register", "vendors", "applicability-statements", "policies", "frameworks",
        ],
      },
      {
        title: "Audits & review",
        keys: ["engagements", "findings", "members", "activity", "roadmap", "notifications", "setup-check"],
      },
    ]);

    const demoOpGroups = resolveWorkflowNavGroups(
      { workspaceId: "demo", memberId: "op", role: "operator" },
      "overview",
    );
    expect(demoOpGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Monitoring & evidence", keys: ["overview", "evidence", "github", "google-workspace"] },
      { title: "Audits & review", keys: ["engagements", "findings", "roadmap"] },
    ]);

    const reviewerGroups = resolveWorkflowNavGroups(
      { workspaceId: "alpha", memberId: "rev", role: "reviewer" },
      "evidence",
    );
    expect(reviewerGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Your work", keys: ["my-work"] },
      { title: "Monitoring & evidence", keys: ["overview", "evidence", "tests"] },
      { title: "Controls & governance", keys: ["vendors"] },
      { title: "Audits & review", keys: ["engagements", "roadmap"] },
    ]);

    const testerGroups = resolveWorkflowNavGroups(
      { workspaceId: "alpha", memberId: "test", role: "tester" },
      "findings",
    );
    expect(testerGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Your work", keys: ["my-work"] },
      { title: "Audits & review", keys: ["findings", "roadmap"] },
    ]);
  });

  test("derives aligned and gap next-action stages along the operator path", () => {
    const aligned = deriveOperatorWorkflowStages(baseWorkflowInput());
    expect(aligned.map((s) => ({ id: s.id, statusLabel: s.statusLabel, actionHref: s.actionHref }))).toEqual([
      { id: "source", statusLabel: "Coverage current", actionHref: "/github" },
      { id: "checks", statusLabel: "Passed", actionHref: "/evidence?check=chk-1" },
      { id: "controls", statusLabel: "Current evidence", actionHref: "/controls?control=701&revision=2" },
      { id: "audit", statusLabel: "Ready to scope", actionHref: "/audit-engagements" },
    ]);

    const gaps = deriveOperatorWorkflowStages(
      baseWorkflowInput({
        coverage: {
          phase: "ready",
          scopeStatus: "not_configured",
          repository: null,
          freshness: "unknown",
          lastWindowComplete: null,
          hasCheckpoint: false,
        },
        overview: {
          total: 2,
          passed: 1,
          failed: 1,
          insufficientEvidence: 0,
          tenantCount: 0, repositoryCount: 1,
          latestCheckedAt: "2026-12-03T09:00:00Z",
          recentChecks: [
            {
              id: "chk-fail-9",
              title: "Emergency merge approval",
              repository: "acme/edge",
              checkedAt: "2026-12-03T09:00:00Z",
              status: "failed",
            },
          ],
        },
        overdue: {
          phase: "ready",
          scope: "mine",
          totalOverdue: 2,
          firstRequestHref: "/controls?control=88&request=99",
        },
      }),
    );
    expect(gaps[0]?.actionHref).toBe("/github");
    expect(gaps[1]?.actionHref).toBe("/evidence?check=chk-fail-9");
    expect(gaps[2]?.actionHref).toBe("/controls?control=88&request=99");
    expect(gaps[3]?.statusLabel).toBe("Review gaps first");
  });

  test("requires affirmative scoped check outcomes independently of workspace check totals", () => {
    for (const [currentCheckOutcomes, controlStatus, auditStatus] of [
      [{ passed: 2, failed: 1, insufficientEvidence: 1 }, "Linked checks failed", "Review gaps first"],
      [{ passed: 2, failed: 0, insufficientEvidence: 1 }, "Insufficient linked evidence", "Review gaps first"],
      [{ passed: 0, failed: 0, insufficientEvidence: 0 }, "No linked checks", "Review gaps first"],
      [undefined, "Check outcomes unavailable", "Readiness unavailable"],
    ] as const) {
      const stages = deriveOperatorWorkflowStages(baseWorkflowInput({
        scopedControls: { ...coveredControls, currentCheckOutcomes },
      }));
      expect(stages[1]?.statusLabel).toBe("Passed");
      expect(stages[2]?.statusLabel).toBe(controlStatus);
      expect(stages[3]?.statusLabel).toBe(auditStatus);
    }
  });

  test("never shows Ready to scope or Coverage current while upstream coverage, checks, or controls are loading", () => {
    const loadingCases: Partial<WorkflowDerivationInput>[] = [
      { coverage: { phase: "loading" } },
      { schedule: { phase: "loading" } },
      { overview: undefined },
      { overdue: { phase: "loading" } },
      { scopedControls: { phase: "loading" } },
      { exceptions: { phase: "loading" } },
      { remediation: { phase: "loading" } },
    ];

    for (const partial of loadingCases) {
      const stages = deriveOperatorWorkflowStages(baseWorkflowInput(partial));
      const audit = stages.find((s) => s.id === "audit")!;
      expect(audit.statusLabel).toBe("Verification pending");
      expect(audit.readiness).toBe("pending");
      expect(stages.some((s) => s.statusLabel === "Ready to scope")).toBe(false);
    }

    const loadingCoverageStages = deriveOperatorWorkflowStages(
      baseWorkflowInput({ coverage: { phase: "loading" } }),
    );
    expect(loadingCoverageStages[0]?.statusLabel).toBe("Loading coverage");
    expect(loadingCoverageStages[0]?.readiness).toBe("pending");
  });

  test("never shows Ready to scope or Coverage current when coverage, schedule, checks governance, or controls are unavailable or errored", () => {
    const unavailableCases: Partial<WorkflowDerivationInput>[] = [
      { coverage: { phase: "error" } },
      { coverage: { phase: "unavailable" } },
      { schedule: { phase: "error" } },
      { schedule: { phase: "unavailable" } },
      { overdue: { phase: "error" } },
      { overdue: { phase: "unavailable" } },
      { scopedControls: { phase: "error" } },
      { scopedControls: { phase: "unavailable" } },
      { exceptions: { phase: "error" } },
      { exceptions: { phase: "unavailable" } },
      { remediation: { phase: "error" } },
      { remediation: { phase: "unavailable" } },
      { isDemoWorkspace: true },
    ];

    for (const partial of unavailableCases) {
      const stages = deriveOperatorWorkflowStages(baseWorkflowInput(partial));
      const audit = stages.find((s) => s.id === "audit")!;
      expect(audit.statusLabel).toBe("Readiness unavailable");
      expect(audit.readiness).toBe("unavailable");
      expect(stages.some((s) => s.statusLabel === "Ready to scope")).toBe(false);
    }

    for (const badCoverage of [{ phase: "error" as const }, { phase: "unavailable" as const }]) {
      const stages = deriveOperatorWorkflowStages(baseWorkflowInput({ coverage: badCoverage }));
      expect(stages[0]?.statusLabel).toBe("Coverage unavailable");
    }
  });

  test("requires affirmative current freshness AND affirmative complete latest window before showing Coverage current", () => {
    // Combined case: future/recorded checkpoint + unknown freshness + null latest completeness
    const combinedUnknown = deriveOperatorWorkflowStages(
      baseWorkflowInput({
        coverage: {
          phase: "ready",
          scopeStatus: "recorded",
          repository: "acme/core",
          freshness: "unknown",
          lastWindowComplete: null,
          hasCheckpoint: true,
        },
      }),
    );
    expect(combinedUnknown[0]?.statusLabel).toBe("Coverage unavailable");
    expect(combinedUnknown[0]?.readiness).toBe("unavailable");
    expect(combinedUnknown[3]?.statusLabel).toBe("Readiness unavailable");

    // Individual unknown freshness even when lastWindowComplete is true and checkpoint exists
    const unknownFreshnessOnly = deriveOperatorWorkflowStages(
      baseWorkflowInput({
        coverage: {
          phase: "ready",
          scopeStatus: "recorded",
          repository: "acme/core",
          freshness: "unknown",
          lastWindowComplete: true,
          hasCheckpoint: true,
        },
      }),
    );
    expect(unknownFreshnessOnly[0]?.statusLabel).toBe("Coverage unavailable");
    expect(unknownFreshnessOnly[3]?.statusLabel).toBe("Readiness unavailable");

    // Individual null latest completeness even when freshness is current and checkpoint exists
    const nullCompletenessOnly = deriveOperatorWorkflowStages(
      baseWorkflowInput({
        coverage: {
          phase: "ready",
          scopeStatus: "recorded",
          repository: "acme/core",
          freshness: "current",
          lastWindowComplete: null,
          hasCheckpoint: true,
        },
      }),
    );
    expect(nullCompletenessOnly[0]?.statusLabel).toBe("Coverage unavailable");
    expect(nullCompletenessOnly[3]?.statusLabel).toBe("Readiness unavailable");
  });
});

const operatorAccess: WorkspaceAccess = {
  workspaceId: "workflow-fixture",
  memberId: "ops-lead",
  role: "operator",
};

const failedCheck: Check = {
  id: "chk-failed-101",
  title: "Production change approval",
  description: "Verify independent review before merge.",
  repository: "acme/settlement",
  checkedAt: "2026-12-03T08:30:00Z",
  status: "failed",
  rule: "Independent approval must precede merge.",
  observations: [
    {
      id: "obs-1",
      label: "Late review",
      detail: "Approval arrived after merge.",
      recordedAt: "2026-12-03T08:29:00Z",
      source: "GitHub review #101",
    },
  ],
};

const passedCheck: Check = {
  id: "chk-passed-102",
  title: "Protected branch checks",
  description: "Verify required status checks.",
  repository: "acme/settlement",
  checkedAt: "2026-12-03T09:00:00Z",
  status: "passed",
  rule: "Status checks required before merge.",
  observations: [],
};

function buildOverview(access: WorkspaceAccess, checks: readonly Check[]): Overview {
  return {
    access,
    total: checks.length,
    passed: checks.filter((c) => c.status === "passed").length,
    failed: checks.filter((c) => c.status === "failed").length,
    insufficientEvidence: checks.filter((c) => c.status === "insufficient_evidence").length,
    tenantCount: 0, repositoryCount: new Set(checks.map((c) => c.repository)).size,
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

async function expectNoOverflowAndAccessible(page: Page) {
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
}

test("groups signed-in navigation by workflow and restores mobile drawer focus on pointer open + Escape", async ({
  page,
}) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({ json: buildOverview(operatorAccess, [passedCheck]) }),
  );
  await routeChecks(page, (route) =>
    route.fulfill({ json: { access: operatorAccess, checks: [passedCheck] } }),
  );
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) =>
    route.fulfill({
      json: {
        access: operatorAccess,
        scope: "mine",
        asOf: "2026-12-03",
        totalOverdue: 0,
        requests: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/program/scope*", (route) =>
    route.fulfill({ json: { access: operatorAccess, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/workspace/readiness/exceptions*", (route) =>
    route.fulfill({
      json: {
        access: operatorAccess,
        scope: "open",
        asOf: "2026-12-03T09:00:00Z",
        counts: { pending: 0, approved: 0, rejected: 0, expired: 0, lapsed: 0, undecidable: 0 },
        exceptions: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/connectors/github/coverage", (route) =>
    route.fulfill({
      json: {
        workspaceId: operatorAccess.workspaceId,
        memberId: operatorAccess.memberId,
        configured: false,
        repository: null,
        scopeStatus: "not_configured",
        lastVerifiedAt: null,
        asOf: "2026-12-03T09:00:00Z",
        coverage: null,
        cadence: null,
        freshness: "unknown",
      },
    }),
  );
  await page.route("**/api/connectors/github/schedule*", (route) =>
    route.fulfill({
      json: {
        workspaceId: operatorAccess.workspaceId,
        memberId: operatorAccess.memberId,
        configured: false,
        requiresScopeRefresh: false,
        schedule: null,
        runs: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview", exact: true, level: 1 })).toBeVisible();

  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (compact) {
    const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
    await expect(toggle).toBeVisible();
    const box = await toggle.boundingBox();
    expect(box && box.width >= 44 && box.height >= 44).toBe(true);
    await toggle.click();
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(drawer).toBeVisible();
    for (const groupTitle of ["Monitoring & evidence", "Controls & governance", "Audits & review"]) {
      await expect(drawer.getByText(groupTitle, { exact: true })).toBeVisible();
    }
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await expect(toggle).toBeFocused();
  } else {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    for (const groupTitle of ["Monitoring & evidence", "Controls & governance", "Audits & review"]) {
      await expect(sidebar.getByText(groupTitle, { exact: true })).toBeVisible();
    }
  }

  await expectNoOverflowAndAccessible(page);
});

test("holds Ready to scope and Coverage current while loading, unavailable, or missing current/complete coverage, and avoids overclaiming metric copy", async ({
  page,
}) => {
  let mode: "loading" | "error" | "unknown_future" | "healthy" | "mixed_off_page" = "loading";
  let releasePending!: () => void;
  const pendingGate = new Promise<void>((resolve) => {
    releasePending = resolve;
  });

  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({ json: buildOverview(operatorAccess, [passedCheck]) }),
  );
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) =>
    route.fulfill({
      json: {
        access: operatorAccess,
        scope: "mine",
        asOf: "2026-12-03",
        totalOverdue: 0,
        requests: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/program/scope*", async (route) => {
    if (mode === "loading") await pendingGate;
    if (mode === "error") return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({
      json: {
        access: operatorAccess,
        entries: [
          {
            id: "501",
            kind: "system",
            name: "Settlement core",
            description: "Core settlement",
            createdAt: "2026-11-01T00:00:00Z",
            createdByMemberId: operatorAccess.memberId,
          },
        ],
        nextBefore: null,
      },
    });
  });
  await page.route("**/api/workspace/readiness/control-evidence*", (route) => {
    const mixed = mode === "mixed_off_page";
    const older = new URL(route.request().url()).searchParams.has("before");
    return route.fulfill({
      json: {
        access: operatorAccess,
        scopeEntry: { id: "501", kind: "system", name: "Settlement core" },
        asOf: "2026-12-03T09:00:00Z",
        counts: {
          currentEvidence: mixed ? 2 : 1,
          earlierEvidenceOnly: 0,
          noEvidence: 0,
          earlierScopeOnly: 0,
          currentCheckOutcomes: { passed: 1, failed: mixed ? 1 : 0, insufficientEvidence: mixed ? 1 : 0 },
        },
        controls: [
          {
            id: older ? "700" : "701",
            title: older ? "Release rollback control" : "Independent approval control",
            revision: 2,
            ownerMemberId: operatorAccess.memberId,
            ownerActive: true,
            evidenceStatus: "current",
            hasCurrentManualEvidence: false,
            hasCurrentCheckEvidence: true,
            currentCheckOutcomes: older
              ? { passed: 0, failed: 1, insufficientEvidence: 1 }
              : { passed: 1, failed: 0, insufficientEvidence: 0 },
          },
        ],
        nextBefore: mixed && !older ? "701" : null,
      },
    });
  });
  await page.route("**/api/workspace/readiness/exceptions*", (route) =>
    route.fulfill({
      json: {
        access: operatorAccess,
        scope: "open",
        asOf: "2026-12-03T09:00:00Z",
        counts: { pending: 0, approved: 0, rejected: 0, expired: 0, lapsed: 0, undecidable: 0 },
        exceptions: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/connectors/github/coverage", async (route) => {
    if (mode === "loading") await pendingGate;
    if (mode === "error") return route.fulfill({ status: 503, json: { error: "unavailable" } });
    if (mode === "unknown_future") {
      return route.fulfill({
        json: {
          workspaceId: operatorAccess.workspaceId,
          memberId: operatorAccess.memberId,
          configured: true,
          repository: "acme/settlement",
          scopeStatus: "recorded",
          lastVerifiedAt: "2026-12-03T08:55:00Z",
          asOf: "2026-12-03T09:00:00Z",
          coverage: {
            checkpoint: "2099-01-01T00:00:00Z",
            lastWindow: null,
          },
          cadence: { intervalHours: 24, nextDueAt: "2099-01-02T00:00:00Z" },
          freshness: "unknown",
        },
      });
    }
    return route.fulfill({
      json: {
        workspaceId: operatorAccess.workspaceId,
        memberId: operatorAccess.memberId,
        configured: true,
        repository: "acme/settlement",
        scopeStatus: "recorded",
        lastVerifiedAt: "2026-12-03T08:55:00Z",
        asOf: "2026-12-03T09:00:00Z",
        coverage: {
          checkpoint: "2026-12-03T09:00:00Z",
          lastWindow: {
            from: "2026-12-02T09:00:00Z",
            until: "2026-12-03T09:00:00Z",
            recordedAt: "2026-12-03T09:00:00Z",
            complete: true,
            captured: 2,
            reason: null,
          },
        },
        cadence: { intervalHours: 24, nextDueAt: "2026-12-04T09:00:00Z" },
        freshness: "current",
      },
    });
  });
  await page.route("**/api/connectors/github/schedule*", (route) =>
    route.fulfill({
      json: {
        workspaceId: operatorAccess.workspaceId,
        memberId: operatorAccess.memberId,
        configured: true,
        requiresScopeRefresh: false,
        schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-12-04T09:00:00Z" },
        runs: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/remediations/github*", (route) => route.fulfill({
    json: { workspaceId: operatorAccess.workspaceId, memberId: operatorAccess.memberId, tasks: [], nextBefore: null },
  }));

  // 1. Loading coverage & scope -> pending, never Coverage current or Ready to scope
  try {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    const workflow = page.getByRole("region", { name: "Compliance workflow", exact: true });
    await expect(workflow).toBeVisible();
    await expect(workflow.getByText("Loading coverage", { exact: true })).toBeVisible();
    await expect(workflow.getByText("Loading controls", { exact: true })).toBeVisible();
    await expect(workflow.getByText("Verification pending", { exact: true })).toBeVisible();
    await expect(workflow.getByText("Coverage current", { exact: true })).toHaveCount(0);
    await expect(workflow.getByText("Ready to scope", { exact: true })).toHaveCount(0);

    // Metric cards never claim complete coverage or independent reviewer approval from check counts
    const checkResults = page.getByRole("region", { name: "Check results", exact: true });
    await expect(checkResults).not.toContainText("%");
    await expect(checkResults).not.toContainText(/complete source coverage/i);
    await expect(checkResults).not.toContainText(/independent review verified|reviewer approved/i);

    // 2. Release into 503 error state -> unavailable, never Coverage current or Ready to scope
    mode = "error";
  } finally {
    releasePending();
  }

  const workflow = page.getByRole("region", { name: "Compliance workflow", exact: true });
  await expect(workflow.getByText("Coverage unavailable", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Controls unavailable", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Readiness unavailable", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Coverage current", { exact: true })).toHaveCount(0);
  await expect(workflow.getByText("Ready to scope", { exact: true })).toHaveCount(0);

  // 3. Future checkpoint + unknown freshness + null lastWindow -> never Coverage current or Ready to scope
  mode = "unknown_future";
  await page.reload();
  await expect(workflow.getByText("Coverage unavailable", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Current evidence", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Readiness unavailable", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Coverage current", { exact: true })).toHaveCount(0);
  await expect(workflow.getByText("Ready to scope", { exact: true })).toHaveCount(0);

  // 4. Affirmative current freshness + complete latest window + current control evidence -> Ready to scope
  mode = "healthy";
  await page.reload();
  await expect(workflow.getByText("Coverage current", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Passed", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Current evidence", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Ready to scope", { exact: true })).toBeVisible();

  let releaseRefresh!: () => void;
  const refreshGate = new Promise<void>((resolve) => { releaseRefresh = resolve; });
  await page.route("**/api/connectors/github/coverage", async (route) => {
    await refreshGate;
    await route.fallback();
  });
  try {
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(workflow.getByText("Loading coverage", { exact: true })).toBeVisible();
    await expect(workflow.getByText("Ready to scope", { exact: true })).toHaveCount(0);
  } finally {
    releaseRefresh();
  }
  await expect(workflow.getByText("Ready to scope", { exact: true })).toBeVisible();
  await expectNoOverflowAndAccessible(page);

  // A failure outside the visible control page still blocks audit selection.
  mode = "mixed_off_page";
  await page.reload();
  await expect(workflow.getByText("Passed", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Linked checks failed", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Review gaps first", { exact: true })).toBeVisible();
  await expect(workflow.getByText("Ready to scope", { exact: true })).toHaveCount(0);
  const scopedEvidence = page.getByRole("region", { name: "Control evidence by program scope" });
  await expect(scopedEvidence.getByText("1 passed · 1 failed · 1 insufficient evidence")).toBeVisible();
  await expect(scopedEvidence.getByText("Release rollback control")).toHaveCount(0);
  await scopedEvidence.getByRole("button", { name: "Load more scoped controls" }).click();
  await expect(scopedEvidence.getByText("Release rollback control")).toBeVisible();
  await expect(scopedEvidence.getByText("Pinned checks: 0 passed · 1 failed · 1 insufficient evidence")).toBeVisible();
  await expect(workflow.getByText("Linked checks failed", { exact: true })).toBeVisible();
});

test("surfaces clear next actions across missing/failing relationships and drills down to exact check evidence", async ({
  page,
}) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({
      json: buildOverview(operatorAccess, [failedCheck, passedCheck]),
    }),
  );
  await routeChecks(page, (route) =>
    route.fulfill({
      json: { access: operatorAccess, checks: [failedCheck, passedCheck] },
    }),
  );
  await page.route("**/api/checks/*/review", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.route("**/api/checks/*/exceptions*", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) =>
    route.fulfill({
      json: {
        access: operatorAccess,
        scope: "mine",
        asOf: "2026-12-03",
        totalOverdue: 0,
        requests: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/program/scope*", (route) =>
    route.fulfill({
      json: {
        access: operatorAccess,
        entries: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/workspace/readiness/exceptions*", (route) =>
    route.fulfill({
      json: {
        access: operatorAccess,
        scope: "open",
        asOf: "2026-12-03T09:00:00Z",
        counts: { pending: 0, approved: 0, rejected: 0, expired: 0, lapsed: 0, undecidable: 0 },
        exceptions: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/connectors/github/coverage", (route) =>
    route.fulfill({
      json: {
        workspaceId: operatorAccess.workspaceId,
        memberId: operatorAccess.memberId,
        configured: true,
        repository: "acme/settlement",
        scopeStatus: "unverified",
        lastVerifiedAt: null,
        asOf: "2026-12-03T09:00:00Z",
        coverage: null,
        cadence: null,
        freshness: "unknown",
      },
    }),
  );
  await page.route("**/api/connectors/github/schedule*", (route) =>
    route.fulfill({
      json: {
        workspaceId: operatorAccess.workspaceId,
        memberId: operatorAccess.memberId,
        configured: true,
        requiresScopeRefresh: false,
        schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-12-04T09:00:00Z" },
        runs: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));

  await page.goto("/");
  const workflow = page.getByRole("region", { name: "Compliance workflow", exact: true });
  await expect(workflow).toBeVisible();

  await expect(workflow.getByRole("link", { name: "Verify GitHub scope", exact: true })).toHaveAttribute(
    "href",
    "/github",
  );
  const failedAction = workflow.getByRole("link", { name: "Inspect failed check", exact: true });
  await expect(failedAction).toHaveAttribute("href", `/evidence?check=${failedCheck.id}`);
  await expect(workflow.getByRole("link", { name: "Create program scope", exact: true })).toHaveAttribute(
    "href",
    "/program-scope",
  );
  await expect(
    workflow.getByRole("link", { name: "Prepare audit engagement", exact: true }),
  ).toHaveAttribute("href", "/audit-engagements");

  await failedAction.click();
  await expect(page).toHaveURL(`/evidence?check=${failedCheck.id}`);
  await expect(page.getByRole("article", { name: failedCheck.title, exact: true })).toBeVisible();
  await expectNoOverflowAndAccessible(page);
});

test("wraps long workspace and repository identifiers cleanly at 320px with 200% text scaling and preserves stale refresh banner", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 800 });

  const longAccess: WorkspaceAccess = {
    workspaceId: "enterprise-regulatory-settlement-workspace-eu-central-production-01",
    memberId: "ops-lead",
    role: "operator",
  };
  const longCheck: Check = {
    ...failedCheck,
    title: "Cross-region multi-custodian production deployment independent approval check",
    repository: "enterprise-org/settlement-clearing-reconciliation-ledger-service",
  };

  let sessionStatus: 200 | 503 = 200;
  await page.route("**/api/session", (route) =>
    sessionStatus === 200
      ? route.fulfill({ json: longAccess })
      : route.fulfill({ status: 503, json: { error: "unavailable" } }),
  );
  await page.route("**/api/overview", (route) =>
    route.fulfill({ json: buildOverview(longAccess, [longCheck, passedCheck]) }),
  );
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) =>
    route.fulfill({
      json: {
        access: longAccess,
        scope: "mine",
        asOf: "2026-12-03",
        totalOverdue: 0,
        requests: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/program/scope*", (route) =>
    route.fulfill({ json: { access: longAccess, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/workspace/readiness/exceptions*", (route) =>
    route.fulfill({
      json: {
        access: longAccess,
        scope: "open",
        asOf: "2026-12-03T09:00:00Z",
        counts: { pending: 0, approved: 0, rejected: 0, expired: 0, lapsed: 0, undecidable: 0 },
        exceptions: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/connectors/github/coverage", (route) =>
    route.fulfill({
      json: {
        workspaceId: longAccess.workspaceId,
        memberId: longAccess.memberId,
        configured: false,
        repository: null,
        scopeStatus: "not_configured",
        lastVerifiedAt: null,
        asOf: "2026-12-03T09:00:00Z",
        coverage: null,
        cadence: null,
        freshness: "unknown",
      },
    }),
  );
  await page.route("**/api/connectors/github/schedule*", (route) =>
    route.fulfill({
      json: {
        workspaceId: longAccess.workspaceId,
        memberId: longAccess.memberId,
        configured: false,
        requiresScopeRefresh: false,
        schedule: null,
        runs: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview", exact: true, level: 1 })).toBeVisible();

  // Apply 200% root text scaling at 320px width and verify zero horizontal overflow
  await page.evaluate(() => {
    document.documentElement.style.fontSize = "200%";
  });
  const overflowAt200 = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(overflowAt200.scrollWidth).toBeLessThanOrEqual(overflowAt200.clientWidth);

  // Open mobile drawer at 320px/200% text and verify long workspace ID wraps inside drawer without overflow
  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  await toggle.click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText(longAccess.workspaceId, { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(toggle).toBeFocused();

  // Trigger temporary refresh failure and verify last authorized results + load time stay visible
  sessionStatus = 503;
  const probe = page.waitForResponse("**/api/session");
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  expect((await probe).status()).toBe(503);
  const refreshBanner = page.getByRole("region", { name: "Workspace refresh status", exact: true });
  await expect(refreshBanner).toBeVisible();
  await expect(refreshBanner.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(page.getByText(longCheck.title, { exact: true })).toBeVisible();
});
