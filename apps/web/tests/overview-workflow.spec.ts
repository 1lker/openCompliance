import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import {
  deriveOperatorWorkflowStages,
  type WorkflowDerivationInput,
} from "../src/overview-workflow/workflowState";
import { resolveWorkflowNavGroups } from "../src/workspace-nav";

function baseWorkflowInput(overrides: Partial<WorkflowDerivationInput> = {}): WorkflowDerivationInput {
  return {
    isDemoWorkspace: false,
    overview: {
      total: 4,
      passed: 4,
      failed: 0,
      insufficientEvidence: 0,
      repositoryCount: 2,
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
      phase: "ready",
      scopeName: "Core settlement",
      currentEvidence: 3,
      earlierEvidenceOnly: 0,
      noEvidence: 0,
      earlierScopeOnly: 0,
      firstLinkedHref: "/?view=controls&control=701&revision=2",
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
      { title: "Monitoring & evidence", keys: ["overview", "evidence", "github"] },
      {
        title: "Controls & governance",
        keys: ["controls", "program-scope", "risk-register", "applicability-statements", "policies"],
      },
      { title: "Audits & review", keys: ["engagements", "findings", "activity", "roadmap"] },
    ]);

    const demoOpGroups = resolveWorkflowNavGroups(
      { workspaceId: "demo", memberId: "op", role: "operator" },
      "overview",
    );
    expect(demoOpGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Monitoring & evidence", keys: ["overview", "evidence", "github"] },
      { title: "Audits & review", keys: ["engagements", "findings", "roadmap"] },
    ]);

    const reviewerGroups = resolveWorkflowNavGroups(
      { workspaceId: "alpha", memberId: "rev", role: "reviewer" },
      "evidence",
    );
    expect(reviewerGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Monitoring & evidence", keys: ["overview", "evidence"] },
      { title: "Audits & review", keys: ["engagements", "roadmap"] },
    ]);

    const testerGroups = resolveWorkflowNavGroups(
      { workspaceId: "alpha", memberId: "test", role: "tester" },
      "findings",
    );
    expect(testerGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Audits & review", keys: ["findings", "roadmap"] },
    ]);
  });

  test("derives aligned and gap next-action stages along the operator path", () => {
    const aligned = deriveOperatorWorkflowStages(baseWorkflowInput());
    expect(aligned.map((s) => ({ id: s.id, statusLabel: s.statusLabel, actionHref: s.actionHref }))).toEqual([
      { id: "source", statusLabel: "Coverage current", actionHref: "/?view=github" },
      { id: "checks", statusLabel: "Passed", actionHref: "/?view=evidence&check=chk-1" },
      { id: "controls", statusLabel: "Current evidence", actionHref: "/?view=controls&control=701&revision=2" },
      { id: "audit", statusLabel: "Ready to scope", actionHref: "/?view=engagements" },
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
          repositoryCount: 1,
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
          firstRequestHref: "/?view=controls&control=88&request=99",
        },
      }),
    );
    expect(gaps[0]?.actionHref).toBe("/?view=github");
    expect(gaps[1]?.actionHref).toBe("/?view=evidence&check=chk-fail-9");
    expect(gaps[2]?.actionHref).toBe("/?view=controls&control=88&request=99");
    expect(gaps[3]?.statusLabel).toBe("Review gaps first");

    const demoStages = deriveOperatorWorkflowStages(baseWorkflowInput({ isDemoWorkspace: true }));
    expect(demoStages[2]?.actionHref).toBe("/?view=evidence");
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
    repositoryCount: new Set(checks.map((c) => c.repository)).size,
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

  const axe = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
}

test("groups signed-in navigation by workflow and restores mobile drawer focus on pointer open + Escape", async ({
  page,
}) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({ json: buildOverview(operatorAccess, [passedCheck]) }),
  );
  await page.route("**/api/checks", (route) =>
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
        counts: { pending: 0, approved: 0, rejected: 0, expired: 0 },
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

test("surfaces clear next actions across missing/failing relationships and transitions to ready handoff", async ({
  page,
}) => {
  let healthy = false;

  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({
      json: buildOverview(operatorAccess, healthy ? [passedCheck] : [failedCheck, passedCheck]),
    }),
  );
  await page.route("**/api/checks", (route) =>
    route.fulfill({
      json: { access: operatorAccess, checks: healthy ? [passedCheck] : [failedCheck, passedCheck] },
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
        entries: healthy
          ? [
              {
                id: "501",
                kind: "system",
                name: "Settlement core",
                description: "Core settlement",
                createdAt: "2026-11-01T00:00:00Z",
                createdByMemberId: operatorAccess.memberId,
              },
            ]
          : [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/workspace/readiness/control-evidence*", (route) =>
    route.fulfill({
      json: {
        access: operatorAccess,
        scopeEntry: { id: "501", kind: "system", name: "Settlement core" },
        asOf: "2026-12-03T09:00:00Z",
        counts: { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
        controls: [
          {
            id: "701",
            title: "Independent approval control",
            revision: 2,
            ownerMemberId: operatorAccess.memberId,
            ownerActive: true,
            evidenceStatus: "current",
            hasCurrentManualEvidence: false,
            hasCurrentCheckEvidence: true,
          },
        ],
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
        counts: { pending: 0, approved: 0, rejected: 0, expired: 0 },
        exceptions: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/connectors/github/coverage", (route) =>
    route.fulfill({
      json: healthy
        ? {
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
          }
        : {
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
    "/?view=github",
  );
  const failedAction = workflow.getByRole("link", { name: "Inspect failed check", exact: true });
  await expect(failedAction).toHaveAttribute("href", `/?view=evidence&check=${failedCheck.id}`);
  await expect(workflow.getByRole("link", { name: "Create program scope", exact: true })).toHaveAttribute(
    "href",
    "/?view=program-scope",
  );
  await expect(
    workflow.getByRole("link", { name: "Prepare audit engagement", exact: true }),
  ).toHaveAttribute("href", "/?view=engagements");

  // Drill down from the workflow path straight to the exact failing check in Evidence
  await failedAction.click();
  await expect(page).toHaveURL(`/?view=evidence&check=${failedCheck.id}`);
  await expect(page.getByRole("article", { name: failedCheck.title, exact: true })).toBeVisible();

  // Switch fixture to healthy aligned state and return to Overview
  healthy = true;
  await page.goBack();
  await expect(page).toHaveURL("/");
  await expect(workflow.getByText("Coverage current", { exact: true })).toBeVisible();
  await expect(workflow.getByRole("link", { name: "Inspect linked control", exact: true })).toHaveAttribute(
    "href",
    "/?view=controls&control=701&revision=2",
  );
  await expect(
    workflow.getByRole("link", { name: "Select records for audit", exact: true }),
  ).toHaveAttribute("href", "/?view=engagements");
  await expectNoOverflowAndAccessible(page);
});
