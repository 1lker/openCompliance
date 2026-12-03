import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { MemberPage } from "../src/assignment-members/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";

const operatorAccess: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "alpha-operator",
  role: "operator",
};

const sampleCheck = {
  id: "check-1",
  title: "Production change approval",
  description: "Verify independent approval before production merge.",
  repository: "alpha/service",
  checkedAt: "2026-01-12T10:15:30Z",
  status: "passed",
  rule: "Every production merge requires an independent approval.",
  bundleAvailable: true,
  observations: [],
} as const;

const digestA = `sha256:${"a".repeat(64)}`;

async function setupBaseRoutes(page: Page, access: WorkspaceAccess = operatorAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [sampleCheck] } }));
  await page.route("**/api/checks/check-1/review", (route) => route.fulfill({
    json: {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      role: access.role,
      checkId: "check-1",
      evidenceRevisionDigest: digestA,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: sampleCheck,
    },
  }));
  await page.route("**/api/external-findings*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { findings: [], nextAfter: null } });
    }
    return route.continue();
  });
  await page.route("**/api/audit-engagements*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access, engagements: [], nextAfter: null } });
    }
    return route.continue();
  });
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }));
  expect(violations).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const layout = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  expect(layout.scrollWidth).toBeLessThanOrEqual(layout.clientWidth);
}

test("sends exact query params, validates runtime responses, handles loading/empty/error retries, and labels members by name", async ({ page }) => {
  await setupBaseRoutes(page);

  const memberRequests: Array<Record<string, string | null>> = [];
  let testerAttempt = 0;
  let releaseLoading!: () => void;
  const loadingGate = new Promise<void>((resolve) => {
    releaseLoading = resolve;
  });

  await page.route("**/api/workspace/members*", async (route) => {
    const url = new URL(route.request().url());
    const params = {
      workspaceId: url.searchParams.get("workspaceId"),
      memberId: url.searchParams.get("memberId"),
      role: url.searchParams.get("role"),
      prefix: url.searchParams.get("prefix"),
      after: url.searchParams.get("after"),
    };
    memberRequests.push(params);

    if (params.role === "tester") {
      if (!params.prefix) {
        testerAttempt += 1;
        if (testerAttempt === 1) {
          await loadingGate;
          // Malformed runtime payload (invalid member ID uppercase/space) must be rejected.
          await route.fulfill({
            json: {
              access: operatorAccess,
              memberIds: ["INVALID ID!"],
              nextAfter: null,
            },
          });
          return;
        }
        if (testerAttempt === 2) {
          await route.fulfill({ status: 500, json: { error: "server_error" } });
          return;
        }
        await route.fulfill({
          json: {
            access: operatorAccess,
            memberIds: ["alpha-tester-1", "alpha-tester-2"],
            members: [
              { memberId: "alpha-tester-1", displayName: "Ada Lovelace" },
              { memberId: "alpha-tester-2", displayName: "" },
            ],
            nextAfter: null,
          } satisfies MemberPage,
        });
        return;
      }

      if (params.prefix === "Ada L") {
        await route.fulfill({
          json: {
            access: operatorAccess,
            memberIds: ["alpha-tester-1"],
            members: [{ memberId: "alpha-tester-1", displayName: "Ada Lovelace" }],
            nextAfter: null,
          } satisfies MemberPage,
        });
        return;
      }

      if (params.prefix === "missing-prefix") {
        await route.fulfill({
          json: {
            access: operatorAccess,
            memberIds: [],
            nextAfter: null,
          } satisfies MemberPage,
        });
        return;
      }

      await route.fulfill({
        json: {
          access: operatorAccess,
          memberIds: ["alpha-tester-2"],
          nextAfter: null,
        } satisfies MemberPage,
      });
      return;
    }

    if (params.role === "operator") {
      await route.fulfill({
        json: {
          access: operatorAccess,
          memberIds: [],
          nextAfter: null,
        } satisfies MemberPage,
      });
      return;
    }

    await route.fulfill({ json: { access: operatorAccess, memberIds: [], nextAfter: null } });
  });

  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();

  // Open Tester selector: shows loading spinner, then rejects malformed response and offers Retry.
  const testerTrigger = page.getByRole("combobox", { name: /Tester member ID/i });
  await testerTrigger.click();
  await expect(page.getByText("Loading tester members...")).toBeVisible();
  releaseLoading();
  await expect(page.getByRole("alert").filter({ hasText: "Could not load workspace members. Try again." })).toBeVisible();

  // Retry 1 hits 500, Retry 2 succeeds.
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not load workspace members. Try again." })).toBeVisible();
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  // Members with a name are labelled by it; a member ID never labels a named member.
  const listbox = page.getByRole("listbox", { name: "Available tester members" });
  await expect(listbox.getByRole("option")).toHaveCount(2);
  await expect(listbox.getByRole("option", { name: "Ada Lovelace · Tester", exact: true })).toBeVisible();
  await expect(listbox.getByRole("option", { name: /alpha-tester/ })).toHaveCount(0);

  // The prefix matches the start of a display name and may contain a space.
  const searchInput = page.getByLabel("Filter tester members");
  await searchInput.fill("Ada L");
  await expect(listbox.getByRole("option")).toHaveCount(1);
  await expect(listbox.getByRole("option", { name: "Ada Lovelace · Tester", exact: true })).toBeVisible();
  expect(memberRequests.some((entry) => entry.prefix === "Ada L" && entry.role === "tester")).toBe(true);

  // A prefix with no results shows the empty status and no options.
  await searchInput.fill("missing-prefix");
  await expect(page.getByRole("status").filter({ hasText: "missing-prefix" })).toBeVisible();
  await expect(page.getByRole("option")).toHaveCount(0);

  // Valid literal prefix matching alpha-tester-2.
  // A member ID prefix still matches; a member whose name is known to be empty is not labelled by the ID.
  await searchInput.fill("alpha-tester-2");
  await expect(listbox.getByRole("option")).toHaveCount(1);
  await expect(listbox.getByRole("option", { name: "alpha-tester-2" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(testerTrigger).toBeFocused();

  // Empty provisioned members for operator role distinguishes no provisioned members.
  const ownerTrigger = page.getByRole("combobox", { name: /Remediation owner member ID/i });
  await ownerTrigger.click();
  await expect(page.getByText("No provisioned operator members found in this workspace.")).toBeVisible();

  // Verify exact query params sent.
  expect(memberRequests[0]).toEqual({
    workspaceId: "alpha",
    memberId: "alpha-operator",
    role: "tester",
    prefix: null,
    after: null,
  });
  expect(memberRequests.some((entry) => entry.prefix === "alpha-tester-2" && entry.role === "tester")).toBe(true);
  expect(memberRequests.some((entry) => entry.role === "operator" && entry.prefix === null)).toBe(true);
});

test("supports keyboard search, Load more paging + retry, Escape focus restore, and stale request cancellation", async ({ page }) => {
  await setupBaseRoutes(page);

  let failLoadMore = true;
  let releaseSlowInitial!: () => void;
  const slowInitialGate = new Promise<void>((resolve) => {
    releaseSlowInitial = resolve;
  });
  let slowInitialStarted = false;

  await page.route("**/api/workspace/members*", async (route) => {
    const url = new URL(route.request().url());
    const role = url.searchParams.get("role");
    const prefix = url.searchParams.get("prefix");
    const after = url.searchParams.get("after");

    if (role !== "tester") {
      await route.fulfill({ json: { access: operatorAccess, memberIds: ["alpha-operator"], nextAfter: null } });
      return;
    }

    if (!prefix && !after) {
      if (!slowInitialStarted) {
        slowInitialStarted = true;
        await slowInitialGate;
      }
      await route.fulfill({
        json: {
          access: operatorAccess,
          memberIds: ["stale-tester"],
          nextAfter: null,
        } satisfies MemberPage,
      });
      return;
    }

    if (prefix === "alpha" && !after) {
      await route.fulfill({
        json: {
          access: operatorAccess,
          memberIds: ["alpha-tester-01", "alpha-tester-02"],
          nextAfter: "alpha-tester-02",
        } satisfies MemberPage,
      });
      return;
    }

    if (prefix === "alpha" && after === "alpha-tester-02") {
      if (failLoadMore) {
        failLoadMore = false;
        await route.fulfill({ status: 503, json: { error: "temporary_unavailable" } });
        return;
      }
      await route.fulfill({
        json: {
          access: operatorAccess,
          memberIds: ["alpha-tester-02", "alpha-tester-03", "alpha-tester-04"],
          nextAfter: null,
        } satisfies MemberPage,
      });
      return;
    }

    await route.fulfill({ json: { access: operatorAccess, memberIds: [], nextAfter: null } });
  });

  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();

  const testerTrigger = page.getByRole("combobox", { name: /Tester member ID/i });
  await testerTrigger.click();

  // Type literal prefix while initial request is still in flight -> stale response must be discarded!
  const searchInput = page.getByLabel("Filter tester members");
  await searchInput.fill("alpha");
  await expect(page.getByRole("option", { name: "alpha-tester-01 · Tester", exact: true })).toBeVisible();
  releaseSlowInitial();
  await expect(page.getByRole("option", { name: "stale-tester" })).toHaveCount(0);

  // Keyboard navigation in option list: ArrowDown from input -> ArrowDown -> End -> Home.
  await searchInput.press("ArrowDown");
  await expect(page.getByRole("option", { name: "alpha-tester-01 · Tester", exact: true })).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("option", { name: "alpha-tester-02 · Tester", exact: true })).toBeFocused();
  await page.keyboard.press("Home");
  await expect(page.getByRole("option", { name: "alpha-tester-01 · Tester", exact: true })).toBeFocused();
  await page.keyboard.press("End");
  await expect(page.getByRole("option", { name: "alpha-tester-02 · Tester", exact: true })).toBeFocused();

  // Escape closes popup without mutating selection and restores focus to trigger.
  await page.keyboard.press("Escape");
  await expect(testerTrigger).toBeFocused();
  await expect(testerTrigger).toContainText("Select tester");

  // Reopen, search "alpha", tab to Load more -> initial loadMore error preserves loaded items -> Retry succeeds.
  await testerTrigger.click();
  await page.getByLabel("Filter tester members").fill("alpha");
  await expect(page.getByRole("option", { name: "alpha-tester-01 · Tester", exact: true })).toBeVisible();

  const loadMoreBtn = page.getByRole("button", { name: "Load more", exact: true });
  await loadMoreBtn.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("alert").filter({ hasText: "Could not load more members. Try again." })).toBeVisible();
  // Already-loaded items preserved!
  await expect(page.getByRole("option", { name: "alpha-tester-01 · Tester", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "alpha-tester-02 · Tester", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Retry", exact: true }).click();
  // Deduplicated page-2 items appear in order and focus lands on first newly loaded option.
  await expect(page.getByRole("option", { name: "alpha-tester-03 · Tester", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "alpha-tester-02 · Tester", exact: true })).toHaveCount(1);
  await expect(page.getByRole("option", { name: "alpha-tester-03 · Tester", exact: true })).toBeFocused();

  // Navigate with ArrowDown and commit with Space; popup closes and focus restores to trigger.
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("option", { name: "alpha-tester-04 · Tester", exact: true })).toBeFocused();
  await page.keyboard.press("Space");
  await expect(testerTrigger).toBeFocused();
  await expect(testerTrigger).toContainText("alpha-tester-04");
});

test("enforces returned-member-only submission, requestId idempotency, immediate form retirement, and reviewer !== operator", async ({ page }) => {
  await setupBaseRoutes(page);

  const findingRequests: Array<Record<string, unknown>> = [];
  const engagementRequests: Array<Record<string, unknown>> = [];
  let failFindingOnce = true;
  let failEngagementOnce = true;

  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    const memberIds = role === "tester"
      ? ["alpha-tester"]
      : role === "operator"
        ? ["alpha-operator"]
        : ["alpha-operator", "alpha-auditor"];
    return route.fulfill({ json: { access: operatorAccess, memberIds, nextAfter: null } });
  });

  await page.route("**/api/external-findings", async (route) => {
    if (route.request().method() !== "POST") {
      return route.fulfill({ json: { findings: [], nextAfter: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    findingRequests.push(body);
    if (failFindingOnce) {
      failFindingOnce = false;
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fulfill({
      status: 201,
      json: {
        id: "finding-new",
        workspaceId: "alpha",
        title: body.title,
        scope: body.scope,
        createdByMemberId: "alpha-operator",
        testerMemberId: body.testerMemberId,
        remediationOwnerMemberId: body.remediationOwnerMemberId,
        createdAt: "2026-01-15T10:00:00Z",
      },
    });
  });
  await page.route("**/api/external-findings/finding-new*", (route) => route.fulfill({
    json: {
      id: "finding-new",
      workspaceId: "alpha",
      title: "Picker finding",
      scope: "Scope text",
      createdByMemberId: "alpha-operator",
      testerMemberId: "alpha-tester",
      remediationOwnerMemberId: "alpha-operator",
      createdAt: "2026-01-15T10:00:00Z",
      reports: [],
      nextBeforeRevision: null,
    },
  }));

  await page.route("**/api/audit-engagements", async (route) => {
    if (route.request().method() !== "POST") {
      return route.fulfill({ json: { access: operatorAccess, engagements: [], nextAfter: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    engagementRequests.push(body);
    if (failEngagementOnce) {
      failEngagementOnce = false;
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    return route.fulfill({
      status: 201,
      json: {
        id: "eng-new",
        workspaceId: "alpha",
        title: body.title,
        reviewerMemberId: body.reviewerMemberId,
        periodFrom: body.periodFrom,
        periodUntil: body.periodUntil,
        createdByMemberId: "alpha-operator",
        createdAt: "2026-01-15T10:00:00Z",
        periodState: "in_progress",
        revokedAt: null,
        revokedByMemberId: null,
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-new*", (route) => route.fulfill({
    json: {
      access: operatorAccess,
      engagement: {
        id: "eng-new",
        workspaceId: "alpha",
        title: "Picker engagement",
        reviewerMemberId: "alpha-auditor",
        periodFrom: "2026-01-10",
        periodUntil: "2026-01-20",
        createdByMemberId: "alpha-operator",
        createdAt: "2026-01-15T10:00:00Z",
        periodState: "in_progress",
        revokedAt: null,
        revokedByMemberId: null,
      },
      selections: [{ kind: "check", checkId: "check-1", evidenceRevisionDigest: digestA }],
    },
  }));

  // 1. New finding requires returned members & preserves requestId + immediate retirement.
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  await page.getByLabel(/^Title/i).fill("Picker finding");
  await page.getByRole("textbox", { name: /^Scope/i }).fill("Scope text");
  await page.getByRole("button", { name: "Create finding", exact: true }).click();
  await expect(page.getByText("Select a provisioned tester from the workspace members list.").first()).toBeVisible();
  expect(findingRequests).toHaveLength(0);

  await page.getByRole("combobox", { name: /Tester member ID/i }).click();
  await page.getByRole("option", { name: "alpha-tester · Tester", exact: true }).click();
  await page.getByRole("combobox", { name: /Remediation owner member ID/i }).click();
  await page.getByRole("option", { name: "alpha-operator · Operator", exact: true }).click();

  await page.getByRole("button", { name: "Create finding", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not create finding. Try again." })).toBeVisible();
  await page.getByRole("button", { name: "Create finding", exact: true }).click();
  expect(findingRequests).toHaveLength(2);
  expect(findingRequests[0]?.requestId).toBe(findingRequests[1]?.requestId);
  await expect(page.getByRole("heading", { name: "Assign external finding", exact: true })).toHaveCount(0);

  // 2. New engagement blocks operator-as-reviewer, requires returned reviewer, preserves requestId & retires immediately.
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  await page.getByLabel("Engagement title").fill("Picker engagement");
  await page.getByLabel("Period start (UTC, inclusive)").fill("2026-01-10");
  await page.getByLabel("Period end (UTC, exclusive)").fill("2026-01-20");
  await page.getByRole("button", { name: "Select Production change approval" }).click();

  const reviewerTrigger = page.getByRole("combobox", { name: /Reviewer member ID/i });
  await reviewerTrigger.click();
  await page.getByRole("option", { name: "alpha-operator · Operator", exact: true }).click();
  await expect(page.getByText("Reviewer must be a different member from the operator.").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Create engagement", exact: true })).toBeDisabled();

  await reviewerTrigger.click();
  await page.getByRole("option", { name: "alpha-auditor · Reviewer", exact: true }).click();
  await page.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(page.getByText("Could not create the audit engagement. Try again.")).toBeVisible();
  await page.getByRole("button", { name: "Create engagement", exact: true }).click();
  expect(engagementRequests).toHaveLength(2);
  expect(engagementRequests[0]?.requestId).toBe(engagementRequests[1]?.requestId);
  await expect(page.getByRole("heading", { name: "Create audit engagement", exact: true })).toHaveCount(0);
});

test("discards cached records and clears selections on 401, 403, and access mismatch", async ({ page }) => {
  await setupBaseRoutes(page);

  let mode: "ok" | "401" | "403" | "mismatch" = "ok";
  let currentSession: WorkspaceAccess = operatorAccess;

  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) => route.fulfill({ json: currentSession }));

  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    if (mode === "401") {
      return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    }
    if (mode === "403") {
      return route.fulfill({ status: 403, json: { error: "forbidden" } });
    }
    if (mode === "mismatch") {
      return route.fulfill({
        json: {
          access: { workspaceId: "beta", memberId: "beta-operator", role: "operator" },
          memberIds: ["beta-operator"],
          nextAfter: null,
        } satisfies MemberPage,
      });
    }
    return route.fulfill({
      json: {
        access: operatorAccess,
        memberIds: role === "tester" ? ["alpha-tester"] : ["alpha-operator"],
        nextAfter: null,
      } satisfies MemberPage,
    });
  });

  // 403 discards selection & transitions to denied state.
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  await page.getByRole("combobox", { name: /Tester member ID/i }).click();
  await page.getByRole("option", { name: "alpha-tester · Tester", exact: true }).click();
  await expect(page.getByRole("combobox", { name: /Tester member ID/i })).toContainText("alpha-tester");

  mode = "403";
  await page.getByRole("combobox", { name: /Remediation owner member ID/i }).click();
  await expect(page.getByRole("heading", { name: "Workspace access unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("combobox", { name: /Tester member ID/i })).toHaveCount(0);

  // 401 transitions to sign-in screen.
  mode = "ok";
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  mode = "401";
  await page.getByRole("combobox", { name: /Tester member ID/i }).click();
  await expect(page.getByLabel("Access code")).toBeVisible();

  // Mismatched page.access discards selection/cache and revalidates session.
  mode = "ok";
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  await page.getByRole("combobox", { name: /Tester member ID/i }).click();
  await page.getByRole("option", { name: "alpha-tester · Tester", exact: true }).click();

  mode = "mismatch";
  currentSession = { workspaceId: "beta", memberId: "beta-operator", role: "operator" };
  await page.getByRole("combobox", { name: /Remediation owner member ID/i }).click();
  await expect(page.getByRole("heading", { name: "Assign external finding", exact: true })).toHaveCount(0);
  await expect(page.getByText("alpha-tester")).toHaveCount(0);
});

test("meets Light and Dark + Blue accent WCAG 2.2 AA contrast, >= 44px compact targets, and 320px reflow", async ({ page }) => {
  await setupBaseRoutes(page);
  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    return route.fulfill({
      json: {
        access: operatorAccess,
        memberIds: role === "tester"
          ? ["alpha-tester", "alpha-tester-with-a-very-long-identifier-for-wrapping"]
          : ["alpha-operator"],
        nextAfter: "alpha-tester-with-a-very-long-identifier-for-wrapping",
      } satisfies MemberPage,
    });
  });

  // Light mode check with open popup.
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  const testerTrigger = page.getByRole("combobox", { name: /Tester member ID/i });

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  if (viewportWidth < 1024) {
    const triggerBox = await testerTrigger.boundingBox();
    expect(triggerBox?.height ?? 0).toBeGreaterThanOrEqual(44);
  }

  await testerTrigger.click();
  await expect(page.getByRole("option", { name: "alpha-tester · Tester", exact: true })).toBeVisible();
  if (viewportWidth < 1024) {
    const option = page.getByRole("option", { name: "alpha-tester · Tester", exact: true });
    await expect.poll(async () => (await option.boundingBox())?.height ?? 0).toBeGreaterThanOrEqual(44);
  }
  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);

  // Dark + Blue accent check with open popup + 320px 200% zoom check.
  await page.addInitScript(() => {
    window.localStorage.setItem(
      "open-compliance.appearance",
      JSON.stringify({ mode: "dark", accent: "blue" }),
    );
  });
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  await page.getByRole("combobox", { name: /Tester member ID/i }).click();
  await expect(page.getByRole("option", { name: "alpha-tester · Tester", exact: true })).toBeVisible();
  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);

  if (viewportWidth === 360) {
    await page.setViewportSize({ width: 320, height: 800 });
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await expectNoHorizontalOverflow(page);
  }
});
