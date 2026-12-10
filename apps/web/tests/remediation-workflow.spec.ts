import { expect, test, type Locator, type Page } from "@playwright/test";

import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type {
  AssignRemediationRequest,
  RemediationHistoryEntry,
  RemediationPage,
  RemediationTask,
  ScheduleRun,
} from "../src/remediation";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";

function toOverview(checks: readonly Check[], access: WorkspaceAccess): Overview {
  let latestCheckedAt: string | null = null;
  let latestMs = -Infinity;
  for (const entry of checks) {
    const ms = Date.parse(entry.checkedAt);
    if (Number.isFinite(ms) && ms > latestMs) {
      latestMs = ms;
      latestCheckedAt = entry.checkedAt;
    }
  }
  return {
    access,
    total: checks.length,
    passed: checks.filter((entry) => entry.status === "passed").length,
    failed: checks.filter((entry) => entry.status === "failed").length,
    insufficientEvidence: checks.filter((entry) => entry.status === "insufficient_evidence").length,
    tenantCount: 0, repositoryCount: new Set(checks.map((entry) => entry.repository)).size,
    latestCheckedAt,
    recentChecks: checks.slice(0, 5).map(({ id, title, repository, checkedAt, status }) => ({
      id,
      title,
      repository,
      checkedAt,
      status,
    })),
  };
}

/** Opens the dialog that changes the owner, from the Ownership menu, and returns its form. */
async function openOwnerChange(page: Page, remediation: Locator) {
  await remediation.getByRole("button", { name: "Ownership actions" }).click();
  await page.getByRole("menuitem", { name: "Reassign owner" }).click();
  const form = page.getByRole("form", { name: "Remediation ownership" });
  await expect(form).toBeVisible();
  return form;
}

const scope = { workspaceId: "approval-example", memberId: "operator-1" };
const memberNames: Record<string, string> = {
  "operator-1": "Priya Shah", "operator-2": "Marco Alvarez", "former-operator": "Dana Okafor",
};

/** The member as a task response names them next to their member ID. */
function named(memberId: string) {
  return person(memberId, memberNames[memberId] ?? "Lena Fischer", memberId !== "former-operator");
}

test.beforeEach(async ({ page }) => {
  await page.route("**/api/workspace/members?*", (route) => {
    const query = new URL(route.request().url()).searchParams;
    return route.fulfill({
      json: memberPage({
        workspaceId: query.get("workspaceId"),
        memberId: query.get("memberId"),
        role: "operator",
      }, [["operator-1", "Olga Rivera"], ["operator-2", "Oskar Lindqvist"]]),
    });
  });
});
const primarySourceScope = { installationId: "2", repositoryId: "987" };
const differentRepoSourceScope = { installationId: "2", repositoryId: "999" };
const differentInstallationSourceScope = { installationId: "3", repositoryId: "987" };
const failedCheckId = `github-approval-${"1".repeat(64)}`;
const earlierPassedCheckId = `github-approval-${"2".repeat(64)}`;
const laterPassedCheckId = `github-approval-${"3".repeat(64)}`;
const sameSlugDifferentRepoCheckId = `github-approval-${"4".repeat(64)}`;
const differentInstallPassedCheckId = `github-approval-${"6".repeat(64)}`;
const incompleteLaterCheckId = `github-approval-${"5".repeat(64)}`;

const failedAt = "2026-11-25T01:03:04.123456Z";
const earlierPassedAt = "2026-11-24T12:00:00.000000Z";
const laterPassedAt = "2026-11-26T08:45:12.000000Z";
const incompleteLaterAt = "2026-11-26T07:00:00.000000Z";
const ruleText = "An independent approval must precede the merge.";

const failedCheck = {
  id: failedCheckId,
  title: "Infrastructure change approval",
  description: "Verify independent review before production merge.",
  repository: "example/dispatch",
  checkedAt: failedAt,
  status: "failed",
  rule: ruleText,
  observations: [
    {
      id: "obs-failed-44",
      label: "Approval recorded after merge",
      detail: "The reviewer approved pull request #44 after it was merged.",
      recordedAt: "2026-11-25T01:02:58.123456Z",
      source: "GitHub review #44",
    },
  ],
} as const satisfies Check;

const earlierPassedCheck = {
  id: earlierPassedCheckId,
  title: "Prior production change approval",
  description: "Passing check observed before the failure.",
  repository: "example/dispatch",
  checkedAt: earlierPassedAt,
  status: "passed",
  rule: ruleText,
  observations: [],
} as const satisfies Check;

const laterPassedCheck = {
  id: laterPassedCheckId,
  title: "Follow-up production change approval",
  description: "Passing check observed after remediation and repository rename.",
  // Repository display slug changed after rename, while `sourceScope` (`installationId: "2"`, `repositoryId: "987"`) stayed identical!
  repository: "example/dispatch-renamed",
  checkedAt: laterPassedAt,
  status: "passed",
  rule: ruleText,
  observations: [
    {
      id: "obs-passed-49",
      label: "Independent approval recorded",
      detail: "An independent reviewer approved PR #49 before merge.",
      recordedAt: laterPassedAt,
      source: "GitHub review #49",
    },
  ],
} as const satisfies Check;

const sameSlugDifferentRepoCheck = {
  id: sameSlugDifferentRepoCheckId,
  title: "Recreated repository change approval",
  description: "Same display slug (`example/dispatch`) on a different repositoryId.",
  repository: "example/dispatch",
  checkedAt: "2026-11-26T10:00:00.000000Z",
  status: "passed",
  rule: ruleText,
  observations: [],
} as const satisfies Check;

const differentInstallPassedCheck = {
  id: differentInstallPassedCheckId,
  title: "Different installation change approval",
  description: "Same display slug (`example/dispatch`) and repositoryId under a different installationId.",
  repository: "example/dispatch",
  checkedAt: "2026-11-26T11:00:00.000000Z",
  status: "passed",
  rule: ruleText,
  observations: [],
} as const satisfies Check;

const incompleteLaterCheck = {
  id: incompleteLaterCheckId,
  title: "Incomplete later check",
  description: "Incomplete scheduled run after failure.",
  repository: "example/dispatch",
  checkedAt: incompleteLaterAt,
  status: "insufficient_evidence",
  rule: ruleText,
  observations: [],
} as const satisfies Check;

const allChecks: Check[] = [
  failedCheck,
  earlierPassedCheck,
  laterPassedCheck,
  sameSlugDifferentRepoCheck,
  differentInstallPassedCheck,
  incompleteLaterCheck,
];

const failedRun: ScheduleRun = {
  id: "44",
  sourceScope: primarySourceScope,
  dueAt: "2026-11-25T01:00:00Z",
  observedAt: failedAt,
  windowFrom: "2026-11-24T01:00:00Z",
  windowUntil: "2026-11-25T01:00:00Z",
  ruleVersion: "github.change-approval@1",
  result: "failed",
  complete: true,
  reason: null,
  checkIds: [failedCheckId],
};

const earlierPassedRun: ScheduleRun = {
  id: "41",
  sourceScope: primarySourceScope,
  dueAt: "2026-11-24T12:00:00Z",
  observedAt: earlierPassedAt,
  windowFrom: "2026-11-24T01:00:00Z",
  windowUntil: "2026-11-24T12:00:00Z",
  ruleVersion: "github.change-approval@1",
  result: "passed",
  complete: true,
  reason: null,
  checkIds: [earlierPassedCheckId],
};

const incompleteLaterRun: ScheduleRun = {
  id: "48",
  sourceScope: primarySourceScope,
  dueAt: "2026-11-26T07:00:00Z",
  observedAt: incompleteLaterAt,
  windowFrom: "2026-11-25T01:00:00Z",
  windowUntil: "2026-11-26T07:00:00Z",
  ruleVersion: "github.change-approval@1",
  result: "passed",
  complete: false,
  reason: "source_coverage_incomplete",
  checkIds: [incompleteLaterCheckId],
};

const sameSlugDifferentRepoRun: ScheduleRun = {
  id: "50",
  sourceScope: differentRepoSourceScope,
  dueAt: "2026-11-26T10:00:00Z",
  observedAt: "2026-11-26T10:00:00.000000Z",
  windowFrom: "2026-11-25T01:00:00Z",
  windowUntil: "2026-11-26T10:00:00Z",
  ruleVersion: "github.change-approval@1",
  result: "passed",
  complete: true,
  reason: null,
  checkIds: [sameSlugDifferentRepoCheckId],
};

const differentInstallationRun: ScheduleRun = {
  id: "51",
  sourceScope: differentInstallationSourceScope,
  dueAt: "2026-11-26T11:00:00Z",
  observedAt: "2026-11-26T11:00:00.000000Z",
  windowFrom: "2026-11-25T01:00:00Z",
  windowUntil: "2026-11-26T11:00:00Z",
  ruleVersion: "github.change-approval@1",
  result: "passed",
  complete: true,
  reason: null,
  checkIds: [differentInstallPassedCheckId],
};

const laterPassedRun: ScheduleRun = {
  id: "49",
  sourceScope: primarySourceScope,
  dueAt: "2026-11-26T08:00:00Z",
  observedAt: laterPassedAt,
  windowFrom: "2026-11-25T01:00:00Z",
  windowUntil: "2026-11-26T08:00:00Z",
  ruleVersion: "github.change-approval@1",
  result: "passed",
  complete: true,
  reason: null,
  checkIds: [laterPassedCheckId],
};

const allRuns: ScheduleRun[] = [
  differentInstallationRun,
  sameSlugDifferentRepoRun,
  laterPassedRun,
  incompleteLaterRun,
  failedRun,
  earlierPassedRun,
];

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }));
  expect(violations).toEqual([]);
}

type SessionGates = {
  hold401: boolean;
  notifyStarted?: () => void;
  release?: () => void;
  answered?: () => void;
};

// Lets a held `/api/session` 401 through, waits until the route has answered it and the page has rendered a
// frame after that, so a check that the stale rejection signed nobody out runs after the page has acted on it.
async function releaseHeldSessionRejection(page: Page, gates: SessionGates) {
  const answered = new Promise<void>((resolve) => {
    gates.answered = resolve;
  });
  gates.release?.();
  gates.hold401 = false;
  await answered;
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));
}

async function expectNoHorizontalOverflow(page: Page) {
  const layout = await page.evaluate(() => ({
    visible: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
  }));
  expect(layout.content).toBeLessThanOrEqual(layout.visible);
}

async function switchAppearance(page: Page, optionName: string) {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (compact) {
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    if (!(await drawer.isVisible())) {
      await page.getByRole("button", { name: "Open navigation", exact: true }).click();
      await expect(drawer).toBeVisible();
    }
    await drawer.getByRole("button", { name: /^(Operator|Reviewer|Tester|Participant)/ }).click();
    await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
    await page.getByRole("menuitemradio", { name: optionName, exact: true }).click();
    if (await drawer.isVisible()) {
      await page.keyboard.press("Escape");
      await expect(drawer).toHaveCount(0);
    }
    return;
  }
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await nav.getByRole("button", { name: /^(Operator|Reviewer|Tester|Participant)/ }).click();
  await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: optionName, exact: true }).click();
}

test("reuses stable requestId across retries, rotates on target/success, separates no-op receipts from history, and verifies later proof", { tag: "@narrow" }, async ({ page }) => {
  let task: RemediationTask | null = null;
  // Mirrors `github_remediation_assignment_receipts` separately from `github_remediation_history`.
  const receipts = new Map<string, { taskId: string; ownerMemberId: string }>();
  const assignRequests: AssignRemediationRequest[] = [];
  const verifyRequests: unknown[] = [];
  let failNextPost = true;

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview(allChecks, { ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: allChecks, access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({
    json: { ...scope, role: "operator" },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      ...scope,
      configured: true,
      requiresScopeRefresh: false,
      schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-11-27T01:00:00Z" },
      runs: allRuns,
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github", async (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as AssignRemediationRequest;
      expect(body.requestId).toMatch(/^[a-z0-9_-]{1,64}$/);
      assignRequests.push(body);

      if (failNextPost) {
        failNextPost = false;
        return route.fulfill({ status: 500, json: { error: "unavailable" } });
      }

      const existingReceipt = receipts.get(body.requestId);
      if (existingReceipt) {
        if (existingReceipt.ownerMemberId !== body.ownerMemberId) {
          return route.fulfill({ status: 409, json: { error: "remediation_conflict" } });
        }
        return route.fulfill({ json: task });
      }

      if (task === null) {
        const entry: RemediationHistoryEntry = {
          kind: "assigned",
          taskId: "101",
          actorMemberId: scope.memberId,
          actor: named(scope.memberId),
          ownerMemberId: body.ownerMemberId,
          owner: named(body.ownerMemberId),
          proofRunId: null,
          proofCheckId: null,
          recordedAt: "2026-11-25T02:15:00Z",
        };
        task = {
          id: "101",
          failureRunId: body.failureRunId,
          failureCheckId: body.failureCheckId,
          observedAt: failedAt,
          openedAt: "2026-11-25T02:15:00Z",
          assignedAt: "2026-11-25T02:15:00Z",
          ownerMemberId: body.ownerMemberId,
          owner: named(body.ownerMemberId),
          proof: null,
          // Backend returns newest-first (`ORDER BY entry.id DESC`).
          history: [entry],
          historyTruncated: false,
        };
      } else if (task.ownerMemberId !== body.ownerMemberId) {
        const entry: RemediationHistoryEntry = {
          kind: "assigned",
          taskId: task.id,
          actorMemberId: scope.memberId,
          actor: named(scope.memberId),
          ownerMemberId: body.ownerMemberId,
          owner: named(body.ownerMemberId),
          proofRunId: null,
          proofCheckId: null,
          recordedAt: "2026-11-25T03:00:00Z",
        };
        task = {
          ...task,
          ownerMemberId: body.ownerMemberId,
          owner: named(body.ownerMemberId),
          assignedAt: "2026-11-25T03:00:00Z",
          history: [entry, ...task.history],
        };
      }
      // When `task.ownerMemberId === body.ownerMemberId`, only a receipt is stored; `task.history` is NOT appended!
      receipts.set(body.requestId, { taskId: task.id, ownerMemberId: body.ownerMemberId });
      return route.fulfill({ json: task });
    }
    const response: RemediationPage = {
      ...scope,
      tasks: task ? [task] : [],
      nextBefore: null,
    };
    return route.fulfill({ json: response });
  });
  await page.route("**/api/remediations/github/101/verify", async (route) => {
    const body = route.request().postDataJSON();
    verifyRequests.push(body);
    expect(task).not.toBeNull();
    const verifiedEntry: RemediationHistoryEntry = {
      kind: "verified",
      taskId: task!.id,
      actorMemberId: scope.memberId,
      actor: named(scope.memberId),
      ownerMemberId: null,
      owner: null,
      proofRunId: body.proofRunId,
      proofCheckId: body.proofCheckId,
      recordedAt: "2026-11-26T09:10:00Z",
    };
    task = {
      ...task!,
      proof: {
        runId: body.proofRunId,
        checkId: body.proofCheckId,
        observedAt: laterPassedAt,
        verifiedAt: "2026-11-26T09:10:00Z",
        verifiedBy: scope.memberId,
        verifiedByPerson: named(scope.memberId),
      },
      history: [verifiedEntry, ...task!.history],
    };
    return route.fulfill({ json: task });
  });

  await page.goto(`/?view=evidence&check=${failedCheckId}`);

  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(remediation).toBeVisible();
  await expect(remediation.getByText("Unassigned", { exact: true })).toBeVisible();

  const ownerForm = remediation.getByRole("form", { name: "Remediation ownership" });
  const assignButton = ownerForm.getByRole("button", { name: "Assign owner" });
  if ((page.viewportSize()?.width ?? 1440) < 768) {
    const box = await assignButton.boundingBox();
    expect(box?.height ?? 0).toBeGreaterThanOrEqual(44);
  }

  await expect(assignButton).toBeDisabled();
  await ownerForm.getByRole("combobox", { name: /Remediation owner/ }).click();
  await page.getByRole("option", { name: /Olga Rivera/ }).click();

  // 1. First attempt fails with 500; retry for the SAME target reuses the EXACT same `requestId`.
  await assignButton.click();
  await expect(remediation.locator('.astryx-banner-message[role="alert"]'))
    .toContainText("Could not save remediation ownership");
  await assignButton.click();
  await expect(remediation.getByText("Priya Shah").first()).toBeVisible();

  await expect.poll(() => assignRequests).toHaveLength(2);
  expect(assignRequests[0]?.requestId).toBe(assignRequests[1]?.requestId);

  // 2. Idempotent no-op submission with the SAME already-assigned owner rotates to a fresh `requestId`
  //    (because the previous attempt succeeded) and records a receipt WITHOUT adding a history entry!
  await (await openOwnerChange(page, remediation)).getByRole("button", { name: "Save owner" }).click();
  await expect.poll(() => assignRequests).toHaveLength(3);
  await expect(page.getByRole("form", { name: "Remediation ownership" })).toHaveCount(0);
  expect(assignRequests[2]?.requestId).not.toBe(assignRequests[1]?.requestId);
  const timelineAfterNoop = remediation.getByRole("list", { name: "Remediation timeline" }).getByRole("listitem");
  // Only origin failure + 1 initial assignment entry (no duplicate from no-op receipt!).
  await expect(timelineAfterNoop).toHaveCount(2);

  // 3. Changing target after a failed attempt rotates to a fresh `requestId`.
  const editForm = await openOwnerChange(page, remediation);
  failNextPost = true;
  await editForm.getByRole("button", { name: "Save owner" }).click();
  await expect(remediation.locator('.astryx-banner-message[role="alert"]'))
    .toContainText("Could not save remediation ownership");
  const failedOp1RequestId = assignRequests[3]?.requestId;

  await chosenPerson(editForm, "Remediation owner").click();
  await page.keyboard.type("Oskar");
  await page.getByRole("option", { name: /Oskar Lindqvist/ }).click();
  await editForm.getByRole("button", { name: "Save owner" }).click();
  await expect(remediation.getByText("Marco Alvarez").first()).toBeVisible();
  await expect.poll(() => assignRequests).toHaveLength(5);
  expect(assignRequests[4]?.requestId).not.toBe(failedOp1RequestId);
  expect(receipts.size).toBe(3);

  // 4. Attach later passing proof and verify immutable `sourceScope` matching:
  //    - `laterPassedCheckId` (renamed to `example/dispatch-renamed` with SAME `installationId: "2"`, `repositoryId: "987"`) IS offered!
  //    - `sameSlugDifferentRepoCheckId` (`example/dispatch` with DIFFERENT `repositoryId: "999"`) is EXCLUDED!
  //    - `differentInstallPassedCheckId` (`example/dispatch` with DIFFERENT `installationId: "3"`) is EXCLUDED!
  //    - `earlierPassedCheckId` and `incompleteLaterCheckId` are EXCLUDED!
  const proofForm = remediation.getByRole("form", { name: "Attach verification proof" });
  await proofForm.getByRole("combobox", { name: "Later passing run check" }).click();
  const options = page.getByRole("option");
  await expect(options).toHaveCount(1);
  await expect(options.first()).toContainText(laterPassedCheckId);
  await expect(options.first()).toContainText("Observed 26 Nov 2026, 08:45 UTC");
  await expect(page.getByRole("option", { name: new RegExp(sameSlugDifferentRepoCheckId) })).toHaveCount(0);
  await expect(page.getByRole("option", { name: new RegExp(differentInstallPassedCheckId) })).toHaveCount(0);
  await expect(page.getByRole("option", { name: new RegExp(earlierPassedCheckId) })).toHaveCount(0);
  await expect(page.getByRole("option", { name: new RegExp(incompleteLaterCheckId) })).toHaveCount(0);
  await options.first().click();
  await proofForm.getByRole("button", { name: "Attach proof and verify" }).click();

  await expect.poll(() => verifyRequests).toEqual([
    {
      workspaceId: scope.workspaceId,
      memberId: scope.memberId,
      proofRunId: "49",
      proofCheckId: laterPassedCheckId,
    },
  ]);

  const timelineItems = remediation.getByRole("list", { name: "Remediation timeline" }).getByRole("listitem");
  await expect(timelineItems).toHaveCount(4);
  await expect(timelineItems.nth(0)).toContainText("Later passing verification proof attached");
  await expect(timelineItems.nth(0)).toContainText("26 Nov 2026, 09:10 UTC");
  await expect(timelineItems.nth(1)).toContainText("Remediation owner assigned");
  await expect(timelineItems.nth(1)).toContainText("Marco Alvarez");
  await expect(timelineItems.nth(1)).toContainText("25 Nov 2026, 03:00 UTC");
  await expect(timelineItems.nth(1)).not.toContainText(/opened/i);
  await expect(timelineItems.nth(2)).toContainText("Remediation opened and owner assigned");
  await expect(timelineItems.nth(2)).toContainText("Priya Shah");
  await expect(timelineItems.nth(2)).toContainText("25 Nov 2026, 02:15 UTC");
  await expect(timelineItems.nth(3)).toContainText("Failed scheduled run recorded");
  await expect(timelineItems.nth(3)).toContainText("25 Nov 2026, 01:03 UTC");

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  await switchAppearance(page, "Dark");
  await expectAccessible(page);
});

test("renders truncated history notice, retains history after owner removal, and paginates Overview", { tag: ["@narrow", "@webkit"] }, async ({ page, browserName }) => {
  const truncatedHistory: RemediationHistoryEntry[] = Array.from({ length: 30 }, (_, idx) => {
    const seq = 31 - idx;
    const second = String(seq % 60).padStart(2, "0");
    return {
      kind: "assigned",
      taskId: "102",
      actorMemberId: "operator-1",
      actor: named("operator-1"),
      ownerMemberId: seq === 31 ? "former-operator" : `operator-${(seq % 2) + 1}`,
      owner: named(seq === 31 ? "former-operator" : `operator-${(seq % 2) + 1}`),
      proofRunId: null,
      proofCheckId: null,
      recordedAt: `2026-11-25T02:15:${second}Z`,
    };
  });

  const removedOwnerTruncatedTask: RemediationTask = {
    id: "102",
    failureRunId: "44",
    failureCheckId: failedCheckId,
    observedAt: failedAt,
    openedAt: "2026-11-25T02:00:00Z",
    assignedAt: "2026-11-25T02:15:31Z",
    ownerMemberId: null,
    owner: null,
    proof: {
      runId: "49",
      checkId: laterPassedCheckId,
      observedAt: laterPassedAt,
      verifiedAt: "2026-11-26T09:10:00Z",
      verifiedBy: "former-operator",
      verifiedByPerson: named("former-operator"),
    },
    history: [
      {
        kind: "verified",
        taskId: "102",
        actorMemberId: "former-operator",
        actor: named("former-operator"),
        ownerMemberId: null,
        owner: null,
        proofRunId: "49",
        proofCheckId: laterPassedCheckId,
        recordedAt: "2026-11-26T09:10:00Z",
      },
      ...truncatedHistory.slice(0, 29),
    ],
    historyTruncated: true,
  };

  const olderTask: RemediationTask = {
    id: "99",
    failureRunId: "40",
    failureCheckId: `github-approval-${"9".repeat(64)}`,
    observedAt: "2026-11-20T01:03:04Z",
    openedAt: "2026-11-20T02:00:00Z",
    assignedAt: "2026-11-20T02:00:00Z",
    ownerMemberId: "operator-1",
    owner: named("operator-1"),
    proof: null,
    history: [
      {
        kind: "assigned",
        taskId: "99",
        actorMemberId: "operator-1",
        actor: named("operator-1"),
        ownerMemberId: "operator-1",
        owner: named("operator-1"),
        proofRunId: null,
        proofCheckId: null,
        recordedAt: "2026-11-20T02:00:00Z",
      },
    ],
    historyTruncated: false,
  };

  const olderFailedRun: ScheduleRun = {
    id: "40",
    sourceScope: primarySourceScope,
    dueAt: "2026-11-20T01:00:00Z",
    observedAt: "2026-11-20T01:03:04Z",
    windowFrom: "2026-11-19T01:00:00Z",
    windowUntil: "2026-11-20T01:00:00Z",
    ruleVersion: "github.change-approval@1",
    result: "failed",
    complete: true,
    reason: null,
    checkIds: [`github-approval-${"9".repeat(64)}`],
  };

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview(allChecks, { ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: allChecks, access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({
    json: { ...scope, role: "operator" },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      ...scope,
      configured: true,
      requiresScopeRefresh: false,
      schedule: null,
      runs: [differentInstallationRun, sameSlugDifferentRepoRun, laterPassedRun, failedRun, olderFailedRun],
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "102") {
      return route.fulfill({
        json: { ...scope, tasks: [olderTask], nextBefore: null },
      });
    }
    return route.fulfill({
      json: { ...scope, tasks: [removedOwnerTruncatedTask], nextBefore: "102" },
    });
  });

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  // The removed owner reads as a person who left, by name.
  const owner = remediation.locator(".oc-person", { hasText: "Dana Okafor" });
  await expect(owner.first()).toContainText("Left the workspace");
  await expect(owner.filter({ hasNotText: "Left the workspace" })).toHaveCount(0);
  // Nobody owns the task now: the Owner slot says so, and the timeline keeps naming Dana.
  await expect(remediation.getByText("No owner", { exact: true })).toHaveCount(1);
  await expect(remediation.getByText("Latest 30 entries shown", { exact: true })).toBeVisible();
  await expect(remediation.getByText("Dana Okafor").first()).toBeVisible();
  const truncatedTimeline = remediation.getByRole("list", { name: "Remediation timeline" });
  const truncatedItems = truncatedTimeline.getByRole("listitem");
  await expect(truncatedItems).toHaveCount(31);
  await expect(truncatedItems.nth(0)).toContainText("26 Nov 2026, 09:10 UTC");
  await expect(truncatedItems.nth(30)).toContainText("25 Nov 2026, 01:03 UTC");
  await expect(truncatedTimeline).not.toContainText(/opened/i);

  const proofLink = remediation.getByRole("group", { name: "Failure and verification comparison" })
    .getByRole("link");
  await expect(proofLink).toHaveAttribute("href", new RegExp(laterPassedCheckId));
  const focusNext = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  const shiftBack = browserName === "webkit" && process.platform === "darwin" ? "Shift+Alt+Tab" : "Shift+Tab";
  await proofLink.focus();
  await page.keyboard.press(focusNext);
  await page.keyboard.press(shiftBack);
  await expect(proofLink).toBeFocused();
  const hasRing = await proofLink.evaluate((el) => {
    const style = getComputedStyle(el);
    return el.matches(":focus-visible") && style.outlineStyle !== "none" && parseFloat(style.outlineWidth) >= 2;
  });
  expect(hasRing).toBe(true);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  // Overview section shows truncated count (`30+ retained`), removed-owner state, and pagination.
  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  await expect(section).toBeVisible();
  await expect(section.getByText("Latest 30 history entries", { exact: true })).toBeVisible();
  await expect(section.getByText("30+ retained", { exact: true })).toBeVisible();
  await expect(section.getByText("Dana Okafor").first()).toBeVisible();
  await expect(section.getByText("Unknown member")).toHaveCount(0);
  await expect(section.getByText("No owner", { exact: true })).toHaveCount(1);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  await section.getByRole("button", { name: "Older remediations" }).click();
  await expect(section.getByText("Task 99")).toBeVisible();
  await section.getByRole("button", { name: "Verify with passing run" }).click();
  const overviewProofSelector = section.getByRole("combobox", { name: "Later passing run check" });
  await overviewProofSelector.click();
  const overviewOptions = page.getByRole("option");
  await expect(overviewOptions).toHaveCount(1);
  await expect(overviewOptions.first()).toContainText(laterPassedCheckId);
  await page.keyboard.press("Escape");
  await section.getByRole("button", { name: "Latest remediations" }).click();
  await expect(section.getByText("Task 102")).toBeVisible();

  await switchAppearance(page, "Dark");
  await expectAccessible(page);
});

test("uses recorded checks outside the five recent checks and excludes unknown or non-failing run links", async ({ page }) => {
  const summarize = ({ id, title, repository, checkedAt, status }: Check) => ({ id, title, repository, checkedAt, status });
  const recentChecks = Array.from({ length: 5 }, (_, index) => ({
    ...laterPassedCheck,
    id: `recent-check-${index + 1}`,
    checkedAt: `2026-11-28T0${4 - index}:00:00Z`,
  }));
  const runs: ScheduleRun[] = [
    {
      ...laterPassedRun,
      checkIds: [laterPassedCheckId, "unknown-proof"],
      checks: [summarize(laterPassedCheck)],
    },
    {
      ...failedRun,
      checkIds: [failedCheckId, earlierPassedCheckId, "unknown-failure"],
      checks: [summarize(failedCheck), summarize(earlierPassedCheck)],
    },
  ];
  const task: RemediationTask = {
    id: "101", failureRunId: failedRun.id, failureCheckId: failedCheckId, observedAt: failedAt,
    openedAt: failedAt, assignedAt: failedAt, ownerMemberId: scope.memberId, owner: named(scope.memberId),
    proof: null, history: [], historyTruncated: false,
  };
  const access = { ...scope, role: "operator" } as const;
  let evidenceReads = 0;
  await routeChecks(page, (route) => {
    evidenceReads += 1;
    return route.abort();
  });
  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview([...recentChecks, laterPassedCheck, failedCheck, earlierPassedCheck], access),
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ json: {
    ...scope, configured: true, requiresScopeRefresh: false, schedule: null, runs, nextBefore: null,
  } }));
  await page.route("**/api/remediations/github", (route) => route.fulfill({ json: {
    ...scope, tasks: [task], nextBefore: null,
  } }));

  await page.goto("/");
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results").getByText(/\d+ of 8 checks/).first()).toBeVisible();
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  await section.getByRole("button", { name: "Assign failed run" }).click();
  await section.getByRole("combobox", { name: "Failed scheduled run check" }).click();
  const options = page.getByRole("option");
  await expect(options).toHaveCount(1);
  await expect(options.first()).toContainText(failedCheckId);
  await expect(options.first()).toContainText("Observed 25 Nov 2026, 01:03 UTC");
  await page.keyboard.press("Escape");

  await section.getByRole("button", { name: "Verify with passing run" }).click();
  await section.getByRole("combobox", { name: "Later passing run check" }).click();
  await expect(options).toHaveCount(1);
  await expect(options.first()).toContainText(laterPassedCheckId);
  expect(evidenceReads).toBe(0);
});

test("keeps remediation read-only for reviewers without calling operator-only APIs", { tag: "@narrow" }, async ({ page }) => {
  const reviewerAccess = { workspaceId: scope.workspaceId, memberId: "auditor-1", role: "reviewer" as const };
  let remediationRequests = 0;
  let scheduleRequests = 0;

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview([failedCheck], reviewerAccess),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [failedCheck], access: reviewerAccess },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerAccess }));
  await page.route("**/api/remediations/github*", (route) => {
    remediationRequests += 1;
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  });
  await page.route("**/api/connectors/github/schedule*", (route) => {
    scheduleRequests += 1;
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  });

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(remediation.getByText("Read-only", { exact: true })).toBeVisible();
  await expect(remediation.getByRole("form")).toHaveCount(0);
  await expect(remediation.getByRole("button")).toHaveCount(0);
  expect(remediationRequests).toBe(0);
  expect(scheduleRequests).toBe(0);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  await page.goto("/");
  await expect(page.getByRole("region", { name: "GitHub remediations", exact: true })).toHaveCount(0);
  expect(remediationRequests).toBe(0);
});

test("handles 404 unavailable, 500 retry, 409 invalid proof conflict, empty proof state, and 401 session revalidation", async ({ page }) => {
  let activeAccess = { ...scope, role: "operator" as const };
  let mode: "404" | "500" | "ready" | "409-proof" | "401-recover" | "401-expired" = "404";
  const openTask: RemediationTask = {
    id: "105",
    failureRunId: "44",
    failureCheckId: failedCheckId,
    observedAt: failedAt,
    openedAt: "2026-11-25T02:15:00Z",
    assignedAt: "2026-11-25T02:15:00Z",
    ownerMemberId: "operator-1",
    owner: named("operator-1"),
    proof: null,
    history: [
      {
        kind: "assigned",
        taskId: "105",
        actorMemberId: "operator-1",
        actor: named("operator-1"),
        ownerMemberId: "operator-1",
        owner: named("operator-1"),
        proofRunId: null,
        proofCheckId: null,
        recordedAt: "2026-11-25T02:15:00Z",
      },
    ],
    historyTruncated: false,
  };

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview([failedCheck, laterPassedCheck], activeAccess),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [failedCheck, laterPassedCheck], access: activeAccess },
  }));
  await page.route("**/api/session", (route) => {
    if (mode === "401-expired") {
      return route.fulfill({ status: 401, json: { error: "session_required" } });
    }
    if (mode === "401-recover") {
      activeAccess = { workspaceId: scope.workspaceId, memberId: "operator-2", role: "operator" };
    }
    return route.fulfill({ json: activeAccess });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      ...activeAccess,
      configured: true,
      requiresScopeRefresh: false,
      schedule: null,
      runs: mode === "409-proof" ? [laterPassedRun, failedRun] : [failedRun],
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github", (route) => {
    if (mode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (mode === "500") return route.fulfill({ status: 500, json: { error: "unavailable" } });
    if (route.request().method() === "POST" && (mode === "401-recover" || mode === "401-expired")) {
      return route.fulfill({ status: 401, json: { error: "session_required" } });
    }
    return route.fulfill({
      json: {
        ...activeAccess,
        tasks: [openTask],
        nextBefore: null,
      } satisfies RemediationPage,
    });
  });
  await page.route("**/api/remediations/github/105/verify", (route) => route.fulfill({
    status: 409,
    json: { error: "invalid_remediation_proof" },
  }));

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(remediation).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(remediation.getByRole("button", { name: "Refresh" })).toHaveCount(0);
  await expect(remediation.getByRole("region", { name: "Ownership", exact: true })).toHaveCount(0);
  await expect(page.getByText(failedCheck.observations[0].source)).toBeVisible();
  await expectAccessible(page);

  mode = "500";
  await page.reload();
  const errorBanner = remediation.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(errorBanner).toBeVisible();
  mode = "ready";
  await errorBanner.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(remediation.getByText("Priya Shah").first()).toBeVisible();
  const proof = remediation.getByRole("region", { name: "Verification proof", exact: true });
  await expect(proof).toBeVisible();
  await expect(proof.getByRole("combobox", { name: "Later passing run check" })).toHaveCount(0);
  await expect(proof.getByRole("button", { name: "Check for new runs" })).toBeEnabled();
  await expect(proof.getByRole("button", { name: "Load older runs" })).toHaveCount(0);

  mode = "409-proof";
  await page.reload();
  const proofForm = remediation.getByRole("form", { name: "Attach verification proof" });
  await proofForm.getByRole("combobox", { name: "Later passing run check" }).click();
  await page.getByRole("option").first().click();
  await proofForm.getByRole("button", { name: "Attach proof and verify" }).click();
  const alertBanner = remediation.getByRole("alert");
  await expect(alertBanner).toBeVisible();
  await expect(remediation.getByText("Verified", { exact: true })).toHaveCount(0);
  await expect(proofForm).toBeVisible();
  await remediation.getByRole("button", { name: "Refresh" }).click();
  await expect(alertBanner).toHaveCount(0);

  mode = "401-recover";
  await (await openOwnerChange(page, remediation)).getByRole("button", { name: "Save owner" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toHaveCount(0);
  await expect(remediation.getByText("Priya Shah").first()).toBeVisible();

  mode = "401-expired";
  await (await openOwnerChange(page, remediation)).getByRole("button", { name: "Save owner" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
});

test("fetches fresh scheduled runs on both reopening proof selection and clicking Refresh without component remount", async ({ page }) => {
  let exposeLaterPassingRun = false;
  let task: RemediationTask = {
    id: "201",
    failureRunId: "44",
    failureCheckId: failedCheckId,
    observedAt: failedAt,
    openedAt: "2026-11-25T02:15:00Z",
    assignedAt: "2026-11-25T02:15:00Z",
    ownerMemberId: "operator-1",
    owner: named("operator-1"),
    proof: null,
    history: [
      {
        kind: "assigned",
        taskId: "201",
        actorMemberId: "operator-1",
        actor: named("operator-1"),
        ownerMemberId: "operator-1",
        owner: named("operator-1"),
        proofRunId: null,
        proofCheckId: null,
        recordedAt: "2026-11-25T02:15:00Z",
      },
    ],
    historyTruncated: false,
  };
  const verifyRequests: unknown[] = [];

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview([failedCheck, laterPassedCheck], { ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [failedCheck, laterPassedCheck], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({
    json: { ...scope, role: "operator" },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      ...scope,
      configured: true,
      requiresScopeRefresh: false,
      schedule: null,
      runs: exposeLaterPassingRun ? [laterPassedRun, failedRun] : [failedRun],
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github", (route) => route.fulfill({
    json: {
      ...scope,
      tasks: [task],
      nextBefore: null,
    } satisfies RemediationPage,
  }));
  await page.route("**/api/remediations/github/201/verify", async (route) => {
    const body = route.request().postDataJSON();
    verifyRequests.push(body);
    task = {
      ...task,
      proof: {
        runId: body.proofRunId,
        checkId: body.proofCheckId,
        observedAt: laterPassedAt,
        verifiedAt: "2026-11-26T09:10:00Z",
        verifiedBy: scope.memberId,
        verifiedByPerson: named(scope.memberId),
      },
      history: [
        {
          kind: "verified",
          taskId: "201",
          actorMemberId: scope.memberId,
          actor: named(scope.memberId),
          ownerMemberId: null,
          owner: null,
          proofRunId: body.proofRunId,
          proofCheckId: body.proofCheckId,
          recordedAt: "2026-11-26T09:10:00Z",
        },
        ...task.history,
      ],
    };
    return route.fulfill({ json: task });
  });

  // 0. Verify Evidence `Check for new runs` fetches fresh scheduled runs without remounting `RemediationWorkflow`.
  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const evidenceRemediation = page.getByRole("region", { name: "Remediation", exact: true });
  const evidenceProof = evidenceRemediation.getByRole("region", { name: "Verification proof", exact: true });
  await expect(evidenceProof).toBeVisible();
  await expect(evidenceProof.getByRole("combobox", { name: "Later passing run check" })).toHaveCount(0);
  await evidenceRemediation.evaluate((el) => {
    (el as HTMLElement & { __ocIdentity?: string }).__ocIdentity = "evidence-remediation-mounted";
  });
  exposeLaterPassingRun = true;
  await evidenceRemediation.getByRole("button", { name: "Check for new runs" }).click();
  await expect(evidenceRemediation.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();
  expect(
    await evidenceRemediation.evaluate(
      (el) => (el as HTMLElement & { __ocIdentity?: string }).__ocIdentity === "evidence-remediation-mounted",
    ),
  ).toBe(true);
  exposeLaterPassingRun = false;

  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  // Stamp DOM node identity to prove zero remount across reopen & Refresh!
  await section.evaluate((el) => {
    (el as HTMLElement & { __ocIdentity?: string }).__ocIdentity = "overview-remediation-mounted";
  });

  // 1. Open proof verification BEFORE any passing scheduled run exists.
  await section.getByRole("button", { name: "Verify with passing run" }).click();
  const overviewProof = section.getByRole("region", { name: "Verification proof", exact: true });
  await expect(overviewProof).toBeVisible();
  await expect(overviewProof.getByRole("combobox", { name: "Later passing run check" })).toHaveCount(0);

  // 2. Expose new passing run and REOPEN proof selection without remounting -> sees fresh passing run!
  await section.getByRole("button", { name: "Hide proof picker" }).click();
  exposeLaterPassingRun = true;
  await section.getByRole("button", { name: "Verify with passing run" }).click();
  await expect(section.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();

  // 3. Reset to empty while open, click `Refresh` in section header, then expose passing run and click `Refresh` again!
  exposeLaterPassingRun = false;
  await section.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(overviewProof).toBeVisible();
  await expect(overviewProof.getByRole("alert")).toHaveCount(0);
  await expect(overviewProof.locator(`p time[datetime="${failedAt}"]`)).toHaveCount(1);
  await expect(overviewProof.getByRole("combobox", { name: "Later passing run check" })).toHaveCount(0);

  exposeLaterPassingRun = true;
  await section.getByRole("button", { name: "Refresh", exact: true }).click();

  const stillSameNode = await section.evaluate(
    (el) => (el as HTMLElement & { __ocIdentity?: string }).__ocIdentity === "overview-remediation-mounted",
  );
  expect(stillSameNode).toBe(true);

  const selector = section.getByRole("combobox", { name: "Later passing run check" });
  await selector.click();
  const options = page.getByRole("option");
  await expect(options).toHaveCount(1);
  await expect(options.first()).toContainText(laterPassedCheckId);
  await options.first().click();
  await section.getByRole("button", { name: "Attach proof and verify" }).click();

  await expect.poll(() => verifyRequests).toEqual([
    {
      workspaceId: scope.workspaceId,
      memberId: scope.memberId,
      proofRunId: "49",
      proofCheckId: laterPassedCheckId,
    },
  ]);
  await expect(section.getByText("Verified", { exact: true }).first()).toBeVisible();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("distinguishes 5-page capped incomplete remediation and scheduled-run lookups from confirmed absence", async ({ page }) => {
  const targetTaskOnPage6: RemediationTask = {
    id: "606",
    failureRunId: "44",
    failureCheckId: failedCheckId,
    observedAt: failedAt,
    openedAt: "2026-11-25T02:15:00Z",
    assignedAt: "2026-11-25T02:15:00Z",
    ownerMemberId: "operator-2",
    owner: named("operator-2"),
    proof: null,
    history: [
      {
        kind: "assigned",
        taskId: "606",
        actorMemberId: "operator-1",
        actor: named("operator-1"),
        ownerMemberId: "operator-2",
        owner: named("operator-2"),
        proofRunId: null,
        proofCheckId: null,
        recordedAt: "2026-11-25T02:15:00Z",
      },
    ],
    historyTruncated: false,
  };

  let remediationScenario: "task-on-page-6" | "absent-after-page-6" | "absent-immediately" = "task-on-page-6";
  let scheduleScenario: "complete-with-failure" | "failure-on-page-6" | "proof-on-page-6" = "complete-with-failure";
  let failSchedulePage6Once = false;
  const remediationCursors: Array<string | null> = [];
  const scheduleCursors: Array<string | null> = [];

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview([failedCheck, laterPassedCheck], { ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [failedCheck, laterPassedCheck], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({
    json: { ...scope, role: "operator" },
  }));

  await page.route("**/api/remediations/github*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    remediationCursors.push(before);
    if (remediationScenario === "absent-immediately") {
      return route.fulfill({
        json: { ...scope, tasks: [], nextBefore: null } satisfies RemediationPage,
      });
    }
    const pageIndex = before === null ? 1 : Number(before.replace("rem-cursor-", ""));
    const unrelatedTask: RemediationTask = {
      ...targetTaskOnPage6,
      id: String(700 - pageIndex),
      failureRunId: String(900 - pageIndex),
      failureCheckId: `github-approval-${String(pageIndex).padStart(64, "a")}`,
    };
    if (pageIndex < 6) {
      return route.fulfill({
        json: {
          ...scope,
          tasks: [unrelatedTask],
          nextBefore: `rem-cursor-${pageIndex + 1}`,
        } satisfies RemediationPage,
      });
    }
    return route.fulfill({
      json: {
        ...scope,
        tasks: remediationScenario === "task-on-page-6" ? [targetTaskOnPage6] : [],
        nextBefore: null,
      } satisfies RemediationPage,
    });
  });

  await page.route("**/api/connectors/github/schedule*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    scheduleCursors.push(before);
    if (scheduleScenario === "complete-with-failure") {
      return route.fulfill({
        json: {
          ...scope,
          configured: true,
          requiresScopeRefresh: false,
          schedule: null,
          runs: [failedRun],
          nextBefore: null,
        },
      });
    }
    const pageIndex = before === null ? 1 : Number(before.replace("sched-cursor-", ""));
    if (pageIndex === 6 && failSchedulePage6Once) {
      failSchedulePage6Once = false;
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    const fillerRun: ScheduleRun = {
      id: String(800 - pageIndex),
      sourceScope: primarySourceScope,
      dueAt: "2026-11-25T05:00:00Z",
      observedAt: "2026-11-25T05:03:04Z",
      windowFrom: "2026-11-25T04:00:00Z",
      windowUntil: "2026-11-25T05:00:00Z",
      ruleVersion: "github.change-approval@1",
      result: "insufficient_evidence",
      complete: false,
      reason: "source_timeout",
      checkIds: [],
    };
    if (pageIndex < 6) {
      return route.fulfill({
        json: {
          ...scope,
          configured: true,
          requiresScopeRefresh: false,
          schedule: null,
          runs: pageIndex === 1 && scheduleScenario === "proof-on-page-6" ? [failedRun] : [fillerRun],
          nextBefore: `sched-cursor-${pageIndex + 1}`,
        },
      });
    }
    return route.fulfill({
      json: {
        ...scope,
        configured: true,
        requiresScopeRefresh: false,
        schedule: null,
        runs: scheduleScenario === "failure-on-page-6" ? [failedRun] : [laterPassedRun],
        nextBefore: null,
      },
    });
  });

  // 1. Target remediation on page 6 (5 pages capped with `nextBefore !== null`):
  //    MUST suppress `Unassigned` and `Assign owner` and offer `Search older pages`.
  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(remediation.getByText("History scan incomplete", { exact: true })).toBeVisible();
  const searchOlder = remediation.getByRole("button", { name: "Search older pages" });
  await expect(searchOlder).toBeVisible();
  await expect(remediation.getByText("Unassigned", { exact: true })).toHaveCount(0);
  await expect(remediation.getByRole("form", { name: "Remediation ownership" })).toHaveCount(0);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  // Continuing search to page 6 finds `targetTaskOnPage6` (owned by Marco Alvarez).
  await searchOlder.click();
  await expect(searchOlder).toHaveCount(0);
  await expect(remediation.getByText("Marco Alvarez").first()).toBeVisible();
  await expect(remediation.getByText("Open", { exact: true }).first()).toBeVisible();

  // 2. When page 6 reaches `nextBefore: null` with 0 matches, absence IS confirmed -> `Unassigned` + `Assign` appear!
  remediationScenario = "absent-after-page-6";
  await page.reload();
  await expect(searchOlder).toBeVisible();
  await expect(remediation.getByText("Unassigned", { exact: true })).toHaveCount(0);
  await searchOlder.click();
  await expect(searchOlder).toHaveCount(0);
  await expect(remediation.getByText("Unassigned", { exact: true })).toBeVisible();
  await expect(remediation.getByRole("form", { name: "Remediation ownership" })).toBeVisible();

  // 3. Capped 5-page `/api/connectors/github/schedule` lookup on Evidence (`failureRun` on page 6):
  //    Suppresses `Unassigned` and `Assign owner` until `Load older runs` resolves page 6,
  //    and when `Load older runs` fails, replaces the warning banner with one alert whose `Retry`
  //    requests only the failed cursor (`sched-cursor-6`) without re-fetching remediations.
  remediationScenario = "absent-immediately";
  scheduleScenario = "failure-on-page-6";
  await page.reload();
  await expect(remediation.getByText("Run lookup incomplete", { exact: true })).toBeVisible();
  const loadOlderRuns = remediation.getByRole("button", { name: "Load older runs" });
  await expect(loadOlderRuns).toBeVisible();
  await expect(remediation.getByText("Unassigned", { exact: true })).toHaveCount(0);
  await expect(remediation.getByRole("form", { name: "Remediation ownership" })).toHaveCount(0);

  failSchedulePage6Once = true;
  await loadOlderRuns.click();
  const olderRunsErrorBanner = remediation.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(olderRunsErrorBanner).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  await expect(loadOlderRuns).toHaveCount(0);
  const olderRunsRetry = olderRunsErrorBanner.getByRole("button", { name: "Retry", exact: true });
  await expect(olderRunsRetry).toBeEnabled();

  remediationCursors.length = 0;
  scheduleCursors.length = 0;
  await olderRunsRetry.click();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(loadOlderRuns).toHaveCount(0);
  expect(remediationCursors).toEqual([]);
  expect(scheduleCursors).toEqual(["sched-cursor-6"]);
  await expect(remediation.getByText("Unassigned", { exact: true })).toBeVisible();
  await expect(remediation.getByRole("form", { name: "Remediation ownership" })).toBeVisible();

  // 4. Capped 5-page `/api/connectors/github/schedule` proof scan on Overview (`laterPassedRun` on page 6):
  //    Suppresses the confirmed-empty cutoff notice while incomplete, and `Load older runs` reveals the passing proof!
  remediationScenario = "task-on-page-6";
  scheduleScenario = "proof-on-page-6";
  await page.unroute("**/api/remediations/github*");
  await page.route("**/api/remediations/github*", (route) => route.fulfill({
    json: {
      ...scope,
      tasks: [targetTaskOnPage6],
      nextBefore: null,
    } satisfies RemediationPage,
  }));

  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  await section.getByRole("button", { name: "Verify with passing run" }).click();
  const overviewProof = section.getByRole("region", { name: "Verification proof", exact: true });
  const overviewLoadOlder = overviewProof.getByRole("button", { name: "Load older runs" });
  await expect(overviewProof).toBeVisible();
  await expect(overviewLoadOlder).toBeVisible();
  await expect(overviewProof.getByRole("combobox", { name: "Later passing run check" })).toHaveCount(0);
  await expect(overviewProof.locator(`p time[datetime="${failedAt}"]`)).toHaveCount(0);

  await overviewLoadOlder.click();
  await expect(overviewLoadOlder).toHaveCount(0);
  const overviewSelector = section.getByRole("combobox", { name: "Later passing run check" });
  await overviewSelector.click();
  await expect(page.getByRole("option")).toHaveCount(1);
  await expect(page.getByRole("option").first()).toContainText(laterPassedCheckId);
  await page.keyboard.press("Escape");

  await switchAppearance(page, "Dark");
  await expectAccessible(page);
});

test("recovers cleanly from request timeouts across Overview and Evidence without stranding loading or busy flags", async ({ page }) => {
  await page.addInitScript(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 80;
  });

  const task201: RemediationTask = {
    id: "201",
    failureRunId: "44",
    failureCheckId: failedCheckId,
    observedAt: failedAt,
    openedAt: "2026-11-25T02:15:00Z",
    assignedAt: "2026-11-25T02:15:00Z",
    ownerMemberId: "operator-1",
    owner: named("operator-1"),
    proof: null,
    history: [
      {
        kind: "assigned",
        taskId: "201",
        actorMemberId: "operator-1",
        actor: named("operator-1"),
        ownerMemberId: "operator-1",
        owner: named("operator-1"),
        proofRunId: null,
        proofCheckId: null,
        recordedAt: "2026-11-25T02:15:00Z",
      },
    ],
    historyTruncated: false,
  };

  let stallInitialRemediations = true;
  let stallOlderRemediationPage = false;
  let stallOlderSchedulePage = false;
  let remediationMode: "single-task" | "capped-6-pages" = "single-task";
  let scheduleMode: "capped-6-pages" | "complete-with-proof" = "capped-6-pages";
  const remediationCursors: Array<string | null> = [];
  const scheduleCursors: Array<string | null> = [];

  const stallUntilTimeout = () => new Promise<void>((resolve) => {
    setTimeout(resolve, 450);
  });

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview([failedCheck, laterPassedCheck], { ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [failedCheck, laterPassedCheck], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({
    json: { ...scope, role: "operator" },
  }));

  await page.route("**/api/remediations/github*", async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    remediationCursors.push(before);
    if (before === null && stallInitialRemediations) {
      await stallUntilTimeout();
      return route.fulfill({
        json: { ...scope, tasks: [task201], nextBefore: null } satisfies RemediationPage,
      }).catch(() => undefined);
    }
    if (before !== null && stallOlderRemediationPage) {
      await stallUntilTimeout();
    }
    if (remediationMode === "single-task") {
      return route.fulfill({
        json: { ...scope, tasks: [task201], nextBefore: null } satisfies RemediationPage,
      }).catch(() => undefined);
    }
    const pageIndex = before === null ? 1 : Number(before.replace("rem-cursor-", ""));
    const unrelatedTask: RemediationTask = {
      ...task201,
      id: String(700 - pageIndex),
      failureRunId: String(900 - pageIndex),
      failureCheckId: `github-approval-${String(pageIndex).padStart(64, "b")}`,
    };
    if (pageIndex < 6) {
      return route.fulfill({
        json: {
          ...scope,
          tasks: [unrelatedTask],
          nextBefore: `rem-cursor-${pageIndex + 1}`,
        } satisfies RemediationPage,
      }).catch(() => undefined);
    }
    return route.fulfill({
      json: { ...scope, tasks: [task201], nextBefore: null } satisfies RemediationPage,
    }).catch(() => undefined);
  });

  await page.route("**/api/connectors/github/schedule*", async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    scheduleCursors.push(before);
    if (scheduleMode === "complete-with-proof") {
      return route.fulfill({
        json: {
          ...scope,
          configured: true,
          requiresScopeRefresh: false,
          schedule: null,
          runs: [laterPassedRun, failedRun],
          nextBefore: null,
        },
      }).catch(() => undefined);
    }
    const pageIndex = before === null ? 1 : Number(before.replace("sched-cursor-", ""));
    if (pageIndex === 6 && stallOlderSchedulePage) {
      await stallUntilTimeout();
    }
    const fillerRun: ScheduleRun = {
      id: String(850 - pageIndex),
      sourceScope: primarySourceScope,
      dueAt: "2026-11-25T05:00:00Z",
      observedAt: "2026-11-25T05:03:04Z",
      windowFrom: "2026-11-25T04:00:00Z",
      windowUntil: "2026-11-25T05:00:00Z",
      ruleVersion: "github.change-approval@1",
      result: "insufficient_evidence",
      complete: false,
      reason: "source_timeout",
      checkIds: [],
    };
    if (pageIndex < 6) {
      return route.fulfill({
        json: {
          ...scope,
          configured: true,
          requiresScopeRefresh: false,
          schedule: null,
          runs: pageIndex === 1 ? [failedRun] : [fillerRun],
          nextBefore: `sched-cursor-${pageIndex + 1}`,
        },
      }).catch(() => undefined);
    }
    return route.fulfill({
      json: {
        ...scope,
        configured: true,
        requiresScopeRefresh: false,
        schedule: null,
        runs: [laterPassedRun],
        nextBefore: null,
      },
    }).catch(() => undefined);
  });

  // 1. Overview initial lookup timeout -> skeleton clears, shared Home banner reports it with Retry, `Refresh` is enabled and recovers!
  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  const overviewFailure = page.getByRole("alert").filter({ hasText: /GitHub remediations/ });
  await expect(overviewFailure).toBeVisible();
  await expect(section.getByRole("alert")).toHaveCount(0);
  await expect(section.getByText("Not available", { exact: true })).toBeVisible();
  await expect(section.getByRole("status").filter({ hasText: "Loading GitHub remediations" })).toHaveCount(0);
  const overviewRefresh = section.getByRole("button", { name: "Refresh", exact: true });
  await expect(overviewRefresh).toBeEnabled();

  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 5_000;
  });
  stallInitialRemediations = false;
  await overviewRefresh.click();
  await expect(overviewFailure).toHaveCount(0);
  await expect(section.getByText("Task 201")).toBeVisible();
  await expect(overviewRefresh).toBeEnabled();

  // 2. Overview `Load older runs` timeout -> replaces warning banner with a single alert + Retry;
  //    clicking Retry requests only `sched-cursor-6` without dropping page-1 `failedRun`, revealing the passing proof!
  await section.getByRole("button", { name: "Verify with passing run" }).click();
  const overviewProof = section.getByRole("region", { name: "Verification proof", exact: true });
  const overviewLoadOlder = overviewProof.getByRole("button", { name: "Load older runs" });
  await expect(overviewLoadOlder).toBeEnabled();

  stallOlderSchedulePage = true;
  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 80;
  });
  await overviewLoadOlder.click();
  const overviewProofBanner = overviewProof.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(overviewProofBanner).toBeVisible();
  await expect(section.getByRole("alert")).toHaveCount(1);
  await expect(overviewLoadOlder).toHaveCount(0);
  const overviewProofRetry = overviewProofBanner.getByRole("button", { name: "Retry", exact: true });
  await expect(overviewProofRetry).toBeEnabled();
  await expect(overviewProofRetry).not.toHaveAttribute("aria-busy", "true");
  await expect(overviewRefresh).toBeEnabled();

  stallOlderSchedulePage = false;
  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 5_000;
  });
  remediationCursors.length = 0;
  scheduleCursors.length = 0;
  await overviewProofRetry.click();
  await expect(section.getByRole("alert")).toHaveCount(0);
  await expect(overviewLoadOlder).toHaveCount(0);
  expect(remediationCursors).toEqual([]);
  expect(scheduleCursors).toEqual(["sched-cursor-6"]);
  await expect(overviewProof.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();
  await expect(overviewRefresh).toBeEnabled();

  // 3. Evidence initial lookup timeout -> spinner clears, timeout alert renders with Retry, `Refresh` is enabled and recovers!
  stallInitialRemediations = true;
  remediationMode = "capped-6-pages";
  scheduleMode = "capped-6-pages";
  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const initialBanner = remediation.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(initialBanner).toBeVisible();
  await expect(initialBanner.getByRole("button", { name: "Retry", exact: true })).toBeEnabled();
  await expect(remediation.getByRole("status").filter({ hasText: "Loading remediation workflow" })).toHaveCount(0);
  await expect(remediation.getByText("Unassigned", { exact: true })).toHaveCount(0);
  const evidenceRefresh = remediation.getByRole("button", { name: "Refresh", exact: true });
  await expect(evidenceRefresh).toBeEnabled();

  stallInitialRemediations = false;
  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 5_000;
  });
  await initialBanner.getByRole("button", { name: "Retry", exact: true }).click();
  const searchOlderButton = remediation.getByRole("button", { name: "Search older pages" });
  await expect(searchOlderButton).toBeEnabled();
  await expect(evidenceRefresh).toBeEnabled();

  // 4. Evidence `Search older pages` & `Load older runs` timeouts -> each replaces its warning banner with one error
  //    alert whose Retry requests only the failed cursor without dropping loaded rows!
  stallOlderRemediationPage = true;
  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 80;
  });
  await searchOlderButton.click();
  const searchBanner = remediation.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(searchBanner).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  await expect(searchOlderButton).toHaveCount(0);
  const searchRetry = searchBanner.getByRole("button", { name: "Retry", exact: true });
  await expect(searchRetry).toBeEnabled();
  await expect(evidenceRefresh).toBeEnabled();

  stallOlderRemediationPage = false;
  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 5_000;
  });
  remediationCursors.length = 0;
  scheduleCursors.length = 0;
  await searchRetry.click();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(remediation.getByText("Priya Shah").first()).toBeVisible();
  expect(remediationCursors).toEqual(["rem-cursor-6"]);
  expect(scheduleCursors).toEqual([]);

  const evidenceProof = remediation.getByRole("region", { name: "Verification proof", exact: true });
  const evidenceLoadOlder = evidenceProof.getByRole("button", { name: "Load older runs" });
  await expect(evidenceLoadOlder).toBeEnabled();
  await expect(evidenceProof.locator(`p time[datetime="${failedAt}"]`)).toHaveCount(0);
  stallOlderSchedulePage = true;
  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 80;
  });
  await evidenceLoadOlder.click();
  const proofBanner = evidenceProof.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(proofBanner).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  await expect(evidenceLoadOlder).toHaveCount(0);
  const proofRetry = proofBanner.getByRole("button", { name: "Retry", exact: true });
  await expect(proofRetry).toBeEnabled();
  await expect(evidenceRefresh).toBeEnabled();

  stallOlderSchedulePage = false;
  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 5_000;
  });
  remediationCursors.length = 0;
  scheduleCursors.length = 0;
  await proofRetry.click();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(evidenceLoadOlder).toHaveCount(0);
  expect(remediationCursors).toEqual([]);
  expect(scheduleCursors).toEqual(["sched-cursor-6"]);
  await expect(evidenceProof.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();
  await expect(evidenceRefresh).toBeEnabled();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("cancels in-flight pagination and lookup requests cleanly on replacement without stranding busy or loadingOlderRuns flags", async ({ page }) => {
  const task201: RemediationTask = {
    id: "201",
    failureRunId: "44",
    failureCheckId: failedCheckId,
    observedAt: failedAt,
    openedAt: "2026-11-25T02:15:00Z",
    assignedAt: "2026-11-25T02:15:00Z",
    ownerMemberId: "operator-1",
    owner: named("operator-1"),
    proof: null,
    history: [
      {
        kind: "assigned",
        taskId: "201",
        actorMemberId: "operator-1",
        actor: named("operator-1"),
        ownerMemberId: "operator-1",
        owner: named("operator-1"),
        proofRunId: null,
        proofCheckId: null,
        recordedAt: "2026-11-25T02:15:00Z",
      },
    ],
    historyTruncated: false,
  };

  let remediationMode: "single-task" | "capped-6-pages" = "single-task";
  let scheduleMode: "capped-6-pages" | "complete-with-proof" | "empty" = "capped-6-pages";
  let taskOwnerId: "operator-1" | "operator-2" = "operator-1";
  let failFreshSchedule503 = false;

  const gates: {
    holdSchedule: boolean;
    notifyScheduleStarted?: () => void;
    releaseSchedule?: () => void;
    holdFreshSchedule: boolean;
    notifyFreshScheduleStarted?: () => void;
    releaseFreshSchedule?: () => void;
    holdRemediation: boolean;
    notifyRemediationStarted?: () => void;
    releaseRemediation?: () => void;
    holdReload: boolean;
    notifyReloadStarted?: () => void;
    releaseReload?: () => void;
  } = {
    holdSchedule: false,
    holdFreshSchedule: false,
    holdRemediation: false,
    holdReload: false,
  };

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview([failedCheck, laterPassedCheck], { ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [failedCheck, laterPassedCheck], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({
    json: { ...scope, role: "operator" },
  }));

  await page.route("**/api/remediations/github*", async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (remediationMode === "single-task") {
      let replyOwnerId = taskOwnerId;
      if (before === null && gates.holdReload) {
        replyOwnerId = taskOwnerId;
        gates.notifyReloadStarted?.();
        await new Promise<void>((resolve) => {
          gates.releaseReload = resolve;
        });
      }
      const taskForReply: RemediationTask = {
        ...task201,
        ownerMemberId: replyOwnerId,
        owner: named(replyOwnerId),
      };
      return route.fulfill({
        json: { ...scope, tasks: [taskForReply], nextBefore: null } satisfies RemediationPage,
      }).catch(() => undefined);
    }
    const pageIndex = before === null ? 1 : Number(before.replace("rem-cursor-", ""));
    if (pageIndex === 6 && gates.holdRemediation) {
      gates.notifyRemediationStarted?.();
      await new Promise<void>((resolve) => {
        gates.releaseRemediation = resolve;
      });
    }
    const unrelatedTask: RemediationTask = {
      ...task201,
      id: String(750 - pageIndex),
      failureRunId: String(950 - pageIndex),
      failureCheckId: `github-approval-${String(pageIndex).padStart(64, "c")}`,
    };
    if (pageIndex < 6) {
      return route.fulfill({
        json: {
          ...scope,
          tasks: [unrelatedTask],
          nextBefore: `rem-cursor-${pageIndex + 1}`,
        } satisfies RemediationPage,
      }).catch(() => undefined);
    }
    return route.fulfill({
      json: { ...scope, tasks: [task201], nextBefore: null } satisfies RemediationPage,
    }).catch(() => undefined);
  });

  await page.route("**/api/connectors/github/schedule*", async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === null && gates.holdFreshSchedule) {
      const replyFail = failFreshSchedule503;
      gates.notifyFreshScheduleStarted?.();
      await new Promise<void>((resolve) => {
        gates.releaseFreshSchedule = resolve;
      });
      if (replyFail) {
        return route.fulfill({ status: 503, json: { error: "unavailable" } }).catch(() => undefined);
      }
      return route.fulfill({
        json: {
          ...scope,
          configured: true,
          requiresScopeRefresh: false,
          schedule: null,
          runs: [],
          nextBefore: null,
        },
      }).catch(() => undefined);
    }
    if (before === null && failFreshSchedule503) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } }).catch(() => undefined);
    }
    if (scheduleMode === "empty" && before === null) {
      return route.fulfill({
        json: {
          ...scope,
          configured: true,
          requiresScopeRefresh: false,
          schedule: null,
          runs: [],
          nextBefore: null,
        },
      }).catch(() => undefined);
    }
    if (scheduleMode === "complete-with-proof" && before === null) {
      return route.fulfill({
        json: {
          ...scope,
          configured: true,
          requiresScopeRefresh: false,
          schedule: null,
          runs: [laterPassedRun, failedRun],
          nextBefore: null,
        },
      }).catch(() => undefined);
    }
    const pageIndex = before === null ? 1 : Number(before.replace("sched-cursor-", ""));
    if (pageIndex === 6 && gates.holdSchedule) {
      gates.notifyScheduleStarted?.();
      await new Promise<void>((resolve) => {
        gates.releaseSchedule = resolve;
      });
    }
    const fillerRun: ScheduleRun = {
      id: String(880 - pageIndex),
      sourceScope: primarySourceScope,
      dueAt: "2026-11-25T05:00:00Z",
      observedAt: "2026-11-25T05:03:04Z",
      windowFrom: "2026-11-25T04:00:00Z",
      windowUntil: "2026-11-25T05:00:00Z",
      ruleVersion: "github.change-approval@1",
      result: "insufficient_evidence",
      complete: false,
      reason: "source_timeout",
      checkIds: [],
    };
    if (pageIndex < 6) {
      return route.fulfill({
        json: {
          ...scope,
          configured: true,
          requiresScopeRefresh: false,
          schedule: null,
          runs: pageIndex === 1 ? [failedRun] : [fillerRun],
          nextBefore: `sched-cursor-${pageIndex + 1}`,
        },
      });
    }
    return route.fulfill({
      json: {
        ...scope,
        configured: true,
        requiresScopeRefresh: false,
        schedule: null,
        runs: [laterPassedRun],
        nextBefore: null,
      },
    });
  });

  // 1. Overview: Hold `Load older runs` (`loadingOlderRuns === true`), replace via `Refresh`, assert flags clear & `Refresh` enabled!
  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  const overviewRefresh = section.getByRole("button", { name: "Refresh", exact: true });
  await section.getByRole("button", { name: "Verify with passing run" }).click();
  const overviewLoadOlder = section.getByRole("button", { name: "Load older runs" });
  await expect(overviewLoadOlder).toBeEnabled();

  gates.holdSchedule = true;
  const overviewStarted = new Promise<void>((resolve) => {
    gates.notifyScheduleStarted = resolve;
  });
  await overviewLoadOlder.click();
  await overviewStarted;
  await expect(overviewLoadOlder).toBeDisabled();
  await expect(overviewRefresh).toBeEnabled();

  scheduleMode = "complete-with-proof";
  await overviewRefresh.click();
  gates.releaseSchedule?.();
  gates.holdSchedule = false;

  await expect(section.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();
  await expect(section.getByRole("button", { name: "Load older runs" })).toHaveCount(0);
  await expect(overviewRefresh).toBeEnabled();
  await expect(overviewRefresh).not.toHaveAttribute("aria-busy", "true");
  await expect(section.locator('.astryx-banner-message[role="alert"]')).toHaveCount(0);

  // 2. Evidence: Hold `Search older pages` AND `Load older runs`, replace each with a fresh lookup (`Refresh`), assert `busy` / `loadingOlderRuns` are `false` and `Refresh` is enabled!
  remediationMode = "capped-6-pages";
  scheduleMode = "capped-6-pages";
  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const evidenceRefresh = remediation.getByRole("button", { name: "Refresh", exact: true });
  const searchOlderButton = remediation.getByRole("button", { name: "Search older pages" });
  await expect(searchOlderButton).toBeEnabled();

  gates.holdRemediation = true;
  const evidenceRemStarted = new Promise<void>((resolve) => {
    gates.notifyRemediationStarted = resolve;
  });
  await searchOlderButton.click();
  await evidenceRemStarted;
  await expect(searchOlderButton).toBeDisabled();
  await expect(evidenceRefresh).toBeEnabled();

  remediationMode = "single-task";
  await evidenceRefresh.click();
  gates.releaseRemediation?.();
  gates.holdRemediation = false;

  await expect(remediation.getByText("Priya Shah").first()).toBeVisible();
  await expect(remediation.getByRole("button", { name: "Search older pages" })).toHaveCount(0);
  await expect(evidenceRefresh).toBeEnabled();

  const evidenceLoadOlder = remediation.getByRole("button", { name: "Load older runs" });
  await expect(evidenceLoadOlder).toBeEnabled();

  gates.holdSchedule = true;
  const evidenceSchedStarted = new Promise<void>((resolve) => {
    gates.notifyScheduleStarted = resolve;
  });
  await evidenceLoadOlder.click();
  await evidenceSchedStarted;
  await expect(evidenceLoadOlder).toBeDisabled();
  await expect(evidenceRefresh).toBeEnabled();

  scheduleMode = "complete-with-proof";
  await evidenceRefresh.click();
  gates.releaseSchedule?.();
  gates.holdSchedule = false;

  const evidenceProof = remediation.getByRole("region", { name: "Verification proof", exact: true });
  const evidenceProofCombo = evidenceProof.getByRole("combobox", { name: "Later passing run check" });
  await expect(evidenceProofCombo).toBeVisible();
  await expect(evidenceProofCombo).toBeEnabled();
  await expect(remediation.getByRole("button", { name: "Load older runs" })).toHaveCount(0);
  await expect(evidenceProof.getByRole("button", { name: "Check for new runs" })).toBeEnabled();
  await expect(evidenceRefresh).toBeEnabled();
  await expect(evidenceRefresh).not.toHaveAttribute("aria-busy", "true");
  await expect(remediation.locator('.astryx-banner-message[role="alert"]')).toHaveCount(0);

  // 3a. While `reload()` is in flight, every control inside `Verification proof` (`Retry`, `Check for new runs`,
  //     selector, and `Attach proof and verify`) is disabled so no duplicate or racing request can start.
  await evidenceProofCombo.click();
  await page.getByRole("option").first().click();
  const attachProofButton = evidenceProof.getByRole("button", { name: "Attach proof and verify" });
  await expect(attachProofButton).toBeEnabled();

  failFreshSchedule503 = true;
  await evidenceProof.getByRole("button", { name: "Check for new runs" }).click();
  const proofRetryButton = evidenceProof.getByRole("button", { name: "Retry", exact: true });
  await expect(proofRetryButton).toBeEnabled();
  await expect(attachProofButton).toBeEnabled();

  failFreshSchedule503 = false;
  taskOwnerId = "operator-2";
  gates.holdReload = true;
  const reload1Started = new Promise<void>((resolve) => {
    gates.notifyReloadStarted = resolve;
  });
  await evidenceRefresh.click();
  await reload1Started;
  await expect(evidenceRefresh).toBeDisabled();
  await expect(proofRetryButton).toBeDisabled();
  await expect(evidenceProof.getByRole("button", { name: "Check for new runs" })).toBeDisabled();
  await expect(evidenceProofCombo).toBeDisabled();
  await expect(attachProofButton).toBeDisabled();

  gates.releaseReload?.();
  gates.holdReload = false;
  await expect(remediation.getByText("Marco Alvarez").first()).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(evidenceProofCombo).toBeEnabled();
  await expect(evidenceProof.getByRole("button", { name: "Check for new runs" })).toBeEnabled();

  // 3b. A stale in-flight `Check for new runs` or stale timed-out `reload()` never overwrites newer state!
  failFreshSchedule503 = true;
  gates.holdFreshSchedule = true;
  const staleFreshStarted = new Promise<void>((resolve) => {
    gates.notifyFreshScheduleStarted = resolve;
  });
  await evidenceProof.getByRole("button", { name: "Check for new runs" }).click();
  await staleFreshStarted;
  const releaseStaleFresh = gates.releaseFreshSchedule;
  gates.holdFreshSchedule = false;
  failFreshSchedule503 = false;
  await evidenceRefresh.click();
  await expect(evidenceProofCombo).toBeVisible();
  releaseStaleFresh?.();
  await page.evaluate(() => new Promise<void>((resolve) => setTimeout(resolve, 40)));
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(evidenceProofCombo).toBeVisible();

  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 80;
  });
  taskOwnerId = "operator-1";
  gates.holdReload = true;
  const staleReloadStarted = new Promise<void>((resolve) => {
    gates.notifyReloadStarted = resolve;
  });
  await evidenceRefresh.click();
  await staleReloadStarted;
  const releaseStaleReload = gates.releaseReload;
  const timedOutRefreshBanner = remediation.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(timedOutRefreshBanner).toBeVisible();

  gates.holdReload = false;
  taskOwnerId = "operator-2";
  scheduleMode = "complete-with-proof";
  await page.evaluate(() => {
    window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__ = 5_000;
  });
  await timedOutRefreshBanner.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(remediation.getByText("Marco Alvarez").first()).toBeVisible();
  await expect(evidenceProofCombo).toBeVisible();

  releaseStaleReload?.();
  await page.evaluate(() => new Promise<void>((resolve) => setTimeout(resolve, 40)));
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(remediation.getByText("Marco Alvarez").first()).toBeVisible();
  await expect(evidenceProofCombo).toBeVisible();

  await switchAppearance(page, "Dark");
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("ignores outdated 401 session revalidations after a replacement request succeeds across Overview and Evidence", async ({ page }) => {
  let task201: RemediationTask = {
    id: "201",
    failureRunId: "44",
    failureCheckId: failedCheckId,
    observedAt: failedAt,
    openedAt: "2026-11-25T02:15:00Z",
    assignedAt: "2026-11-25T02:15:00Z",
    ownerMemberId: "operator-1",
    owner: named("operator-1"),
    proof: null,
    history: [
      {
        kind: "assigned",
        taskId: "201",
        actorMemberId: "operator-1",
        actor: named("operator-1"),
        ownerMemberId: "operator-1",
        owner: named("operator-1"),
        proofRunId: null,
        proofCheckId: null,
        recordedAt: "2026-11-25T02:15:00Z",
      },
    ],
    historyTruncated: false,
  };

  let failSchedule401 = false;
  let failOlderRemediation401 = false;
  let failVerify401 = false;
  const sessionGates: SessionGates = {
    hold401: false,
  };

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview([failedCheck, laterPassedCheck], { ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [failedCheck, laterPassedCheck], access: { ...scope, role: "operator" } },
  }));

  await page.route("**/api/session", async (route) => {
    if (sessionGates.hold401) {
      sessionGates.notifyStarted?.();
      await new Promise<void>((resolve) => {
        sessionGates.release = resolve;
      });
      await route.fulfill({ status: 401, json: { error: "session_required" } });
      sessionGates.answered?.();
      return;
    }
    return route.fulfill({ json: { ...scope, role: "operator" } });
  });

  await page.route("**/api/remediations/github*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before !== null && failOlderRemediation401) {
      return route.fulfill({ status: 401, json: { error: "session_required" } });
    }
    return route.fulfill({
      json: {
        ...scope,
        tasks: [task201],
        nextBefore: "rem-older-1",
      } satisfies RemediationPage,
    });
  });

  await page.route("**/api/connectors/github/schedule*", (route) => {
    if (failSchedule401) {
      return route.fulfill({ status: 401, json: { error: "session_required" } });
    }
    return route.fulfill({
      json: {
        ...scope,
        configured: true,
        requiresScopeRefresh: false,
        schedule: null,
        runs: [laterPassedRun, failedRun],
        nextBefore: null,
      },
    });
  });

  await page.route("**/api/remediations/github/201/verify", async (route) => {
    if (failVerify401) {
      return route.fulfill({ status: 401, json: { error: "session_required" } });
    }
    const body = route.request().postDataJSON();
    task201 = {
      ...task201,
      proof: {
        runId: body.proofRunId,
        checkId: body.proofCheckId,
        observedAt: laterPassedAt,
        verifiedAt: "2026-11-26T09:10:00Z",
        verifiedBy: scope.memberId,
        verifiedByPerson: named(scope.memberId),
      },
      history: [
        {
          kind: "verified",
          taskId: "201",
          actorMemberId: scope.memberId,
          actor: named(scope.memberId),
          ownerMemberId: null,
          owner: null,
          proofRunId: body.proofRunId,
          proofCheckId: body.proofCheckId,
          recordedAt: "2026-11-26T09:10:00Z",
        },
        ...task201.history,
      ],
    };
    return route.fulfill({ json: task201 });
  });

  // 1a. Overview same-slot: opening proof gets 401 -> starts delayed `/api/session` 401 -> `Refresh` succeeds (200 OK) -> delayed `/api/session` 401 resolves -> zero sign-out!
  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  await expect(section.getByText("Task 201")).toBeVisible();

  failSchedule401 = true;
  sessionGates.hold401 = true;
  const session1Started = new Promise<void>((resolve) => {
    sessionGates.notifyStarted = resolve;
  });
  await section.getByRole("button", { name: "Verify with passing run" }).click();
  await session1Started;

  failSchedule401 = false;
  await section.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(section.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();

  await releaseHeldSessionRejection(page, sessionGates);
  await expect(page.getByRole("heading", { name: /Sign in/ })).toHaveCount(0);
  await expect(section.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();

  // 1b. Overview cross-slot: `Older remediations` gets 401 -> starts delayed `/api/session` 401 -> `Check for new runs` succeeds (200 OK) -> delayed `/api/session` 401 resolves -> zero sign-out!
  failOlderRemediation401 = true;
  sessionGates.hold401 = true;
  const session2Started = new Promise<void>((resolve) => {
    sessionGates.notifyStarted = resolve;
  });
  await section.getByRole("button", { name: "Older remediations" }).click();
  await session2Started;

  failOlderRemediation401 = false;
  await section.getByRole("button", { name: "Check for new runs" }).click();
  await expect(section.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();

  await releaseHeldSessionRejection(page, sessionGates);
  await expect(page.getByRole("heading", { name: /Sign in/ })).toHaveCount(0);
  await expect(section.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();

  // 2a. Evidence same-slot: `Check for new runs` gets 401 -> starts delayed `/api/session` 401 -> `Refresh` succeeds (200 OK) -> delayed `/api/session` 401 resolves -> zero sign-out!
  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(remediation.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();

  failSchedule401 = true;
  sessionGates.hold401 = true;
  const session3Started = new Promise<void>((resolve) => {
    sessionGates.notifyStarted = resolve;
  });
  await remediation.getByRole("button", { name: "Check for new runs" }).click();
  await session3Started;

  failSchedule401 = false;
  await remediation.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(remediation.getByRole("combobox", { name: "Later passing run check" })).toBeVisible();

  await releaseHeldSessionRejection(page, sessionGates);
  await expect(page.getByRole("heading", { name: /Sign in/ })).toHaveCount(0);

  // 2b. Evidence cross-slot: `Attach proof and verify` gets 401 -> starts delayed `/api/session` 401 -> `Check for new runs` succeeds (200 OK) -> delayed `/api/session` 401 resolves -> zero sign-out, and proof attaches cleanly!
  await remediation.getByRole("combobox", { name: "Later passing run check" }).click();
  await page.getByRole("option").first().click();

  failVerify401 = true;
  sessionGates.hold401 = true;
  const session4Started = new Promise<void>((resolve) => {
    sessionGates.notifyStarted = resolve;
  });
  await remediation.getByRole("button", { name: "Attach proof and verify" }).click();
  await session4Started;

  failVerify401 = false;
  await remediation.getByRole("button", { name: "Check for new runs" }).click();
  await expect(remediation.getByRole("combobox", { name: "Later passing run check" })).toBeEnabled();

  await releaseHeldSessionRejection(page, sessionGates);
  await expect(page.getByRole("heading", { name: /Sign in/ })).toHaveCount(0);

  await remediation.getByRole("button", { name: "Attach proof and verify" }).click();
  await expect(remediation.getByText("Verified", { exact: true }).first()).toBeVisible();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("distinguishes cached empty scheduled-run snapshots from confirmed-empty results when a fresh run fetch fails", async ({ page }) => {
  const task201: RemediationTask = {
    id: "201",
    failureRunId: "44",
    failureCheckId: failedCheckId,
    observedAt: failedAt,
    openedAt: "2026-11-25T02:15:00Z",
    assignedAt: "2026-11-25T02:15:00Z",
    ownerMemberId: "operator-1",
    owner: named("operator-1"),
    proof: null,
    history: [
      {
        kind: "assigned",
        taskId: "201",
        actorMemberId: "operator-1",
        actor: named("operator-1"),
        ownerMemberId: "operator-1",
        owner: named("operator-1"),
        proofRunId: null,
        proofCheckId: null,
        recordedAt: "2026-11-25T02:15:00Z",
      },
    ],
    historyTruncated: false,
  };

  const task201Marco: RemediationTask = {
    ...task201,
    ownerMemberId: "operator-2",
    owner: named("operator-2"),
  };

  let remediationBehavior: "task-priya" | "task-marco" | "fail-503" | "fail-403" | "empty" = "task-priya";
  let scheduleBehavior: "empty-ok" | "fail-503" | "fail-403" | "proof-ok" | "hold-fail-503" = "empty-ok";
  let remediationGetCount = 0;
  const scheduleCursors: Array<string | null> = [];
  let notifyHeldScheduleStarted: (() => void) | undefined;
  let releaseHeldSchedule: (() => void) | undefined;

  await page.route("**/api/overview", (route) => route.fulfill({
    json: toOverview([failedCheck, laterPassedCheck], { ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [failedCheck, laterPassedCheck], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({
    json: { ...scope, role: "operator" },
  }));
  await page.route("**/api/remediations/github*", (route) => {
    if (route.request().url().includes("/verify")) {
      return route.fulfill({ status: 409, json: { error: "invalid_remediation_proof" } });
    }
    remediationGetCount += 1;
    if (remediationBehavior === "fail-503") {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    if (remediationBehavior === "fail-403") {
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    return route.fulfill({
      json: {
        ...scope,
        tasks: remediationBehavior === "empty"
          ? []
          : [remediationBehavior === "task-marco" ? task201Marco : task201],
        nextBefore: null,
      } satisfies RemediationPage,
    });
  });
  await page.route("**/api/connectors/github/schedule*", async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    scheduleCursors.push(before);
    if (scheduleBehavior === "hold-fail-503") {
      notifyHeldScheduleStarted?.();
      await new Promise<void>((resolve) => {
        releaseHeldSchedule = resolve;
      });
      return route.fulfill({ status: 503, json: { error: "unavailable" } }).catch(() => undefined);
    }
    if (scheduleBehavior === "fail-503") {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    if (scheduleBehavior === "fail-403") {
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    return route.fulfill({
      json: {
        ...scope,
        configured: true,
        requiresScopeRefresh: false,
        schedule: null,
        runs: scheduleBehavior === "proof-ok" ? [laterPassedRun, failedRun] : [],
        nextBefore: null,
      },
    });
  });

  // 1. Overview `Assign failed run` & `Verify with passing run`: cached `runs: []` + fresh `503` MUST suppress confirmed-empty!
  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });

  await section.getByRole("button", { name: "Assign failed run" }).click();
  await expect(section.getByText("No unverified failed scheduled runs are available to assign.")).toBeVisible();

  scheduleBehavior = "fail-503";
  await section.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(section.getByText("No unverified failed scheduled runs are available to assign.")).toHaveCount(0);
  await expect(section.getByText(/Latest scheduled GitHub runs could not be confirmed because the refresh failed/)).toBeVisible();
  await section.getByRole("button", { name: "Close assignment" }).click();

  scheduleBehavior = "empty-ok";
  await section.getByRole("button", { name: "Verify with passing run" }).click();
  const overviewProof = section.getByRole("region", { name: "Verification proof", exact: true });
  await expect(overviewProof).toBeVisible();
  await expect(overviewProof.getByRole("alert")).toHaveCount(0);
  await expect(overviewProof.locator(`p time[datetime="${failedAt}"]`)).toHaveCount(1);
  await expect(overviewProof.getByRole("combobox", { name: "Later passing run check" })).toHaveCount(0);
  await expect(overviewProof.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);

  scheduleBehavior = "fail-503";
  await section.getByRole("button", { name: "Check for new runs" }).click();
  await expect(overviewProof.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(overviewProof.locator(`p time[datetime="${failedAt}"]`)).toHaveCount(0);
  await expect(section.getByRole("alert")).toHaveCount(1);

  // 2. Evidence `RemediationProofPanel`: confirmed-empty suppression, exact-operation Retry, candidate retention,
  //    single `role="alert"` invariant (verify error, open owner dialog, 403), and non-scheduled Refresh Retry.
  scheduleBehavior = "empty-ok";
  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const ownership = remediation.getByRole("region", { name: "Ownership", exact: true });
  const proof = remediation.getByRole("region", { name: "Verification proof", exact: true });
  const proofBanner = proof.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(proof).toBeVisible();
  await expect(proof.getByRole("alert")).toHaveCount(0);
  await expect(proof.locator(`p time[datetime="${failedAt}"]`)).toHaveCount(1);
  await expect(proof.getByRole("combobox", { name: "Later passing run check" })).toHaveCount(0);

  // 2a. Cached empty + failed `Check for new runs` suppresses confirmed-empty; Retry fetches ONLY schedule (`before=null`).
  scheduleBehavior = "fail-503";
  await remediation.getByRole("button", { name: "Check for new runs" }).click();
  await expect(proofBanner).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  await expect(proof.locator(`p time[datetime="${failedAt}"]`)).toHaveCount(0);
  const proofRetry = proofBanner.getByRole("button", { name: "Retry", exact: true });
  await expect(proofRetry).toBeEnabled();

  remediationGetCount = 0;
  scheduleCursors.length = 0;
  scheduleBehavior = "empty-ok";
  await proofRetry.click();
  await expect(proof.getByRole("alert")).toHaveCount(0);
  await expect(proof.locator(`p time[datetime="${failedAt}"]`)).toHaveCount(1);
  await expect(proof.getByRole("combobox", { name: "Later passing run check" })).toHaveCount(0);
  expect(remediationGetCount).toBe(0);
  expect(scheduleCursors).toEqual([null]);

  // 2b. Failed top-level `Refresh` (remediations 503) suppresses confirmed-empty; Retry calls `reload()` (both endpoints)
  //     and updates the displayed task owner and proof candidates.
  remediationBehavior = "fail-503";
  await remediation.getByRole("button", { name: "Refresh", exact: true }).click();
  const refreshBanner = remediation.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(refreshBanner).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  await expect(proof.locator(`p time[datetime="${failedAt}"]`)).toHaveCount(0);
  const refreshRetry = refreshBanner.getByRole("button", { name: "Retry", exact: true });
  await expect(refreshRetry).toBeEnabled();

  remediationGetCount = 0;
  scheduleCursors.length = 0;
  remediationBehavior = "task-marco";
  scheduleBehavior = "proof-ok";
  await refreshRetry.click();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(ownership.getByText("Marco Alvarez")).toBeVisible();
  const proofSelector = proof.getByRole("combobox", { name: "Later passing run check" });
  await expect(proofSelector).toBeVisible();
  expect(remediationGetCount).toBeGreaterThanOrEqual(1);
  expect(scheduleCursors).toEqual([null]);

  // 2c. Failed `Check for new runs` with loaded candidates retains candidates and Retry requests ONLY schedule (`before=null`).
  scheduleBehavior = "fail-503";
  await proof.getByRole("button", { name: "Check for new runs" }).click();
  await expect(proofBanner).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  await expect(proofSelector).toBeVisible();

  remediationGetCount = 0;
  scheduleCursors.length = 0;
  scheduleBehavior = "proof-ok";
  await proofRetry.click();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  expect(remediationGetCount).toBe(0);
  expect(scheduleCursors).toEqual([null]);
  await expect(proofSelector).toBeVisible();

  // 3a. Verify 409 while a stale `runsFetchError` is active keeps at most one `role="alert"` banner inside Remediation.
  scheduleBehavior = "fail-503";
  await proof.getByRole("button", { name: "Check for new runs" }).click();
  await expect(proofBanner).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  await proofSelector.click();
  await page.getByRole("option").first().click();
  await proof.getByRole("button", { name: "Attach proof and verify" }).click();
  await expect(remediation.getByRole("alert")).toHaveCount(1);

  // 3b. Opening Reassign owner while `Check for new runs` fails never leaks a runs alert into the owner dialog.
  scheduleBehavior = "hold-fail-503";
  const heldScheduleStarted = new Promise<void>((resolve) => {
    notifyHeldScheduleStarted = resolve;
  });
  await proof.getByRole("button", { name: "Check for new runs" }).click();
  await heldScheduleStarted;
  await openOwnerChange(page, remediation);
  const ownerDialog = page.getByRole("dialog", { name: "Reassign owner" });
  releaseHeldSchedule?.();
  await page.evaluate(() => new Promise<void>((resolve) => setTimeout(resolve, 40)));
  await expect(ownerDialog.getByRole("alert")).toHaveCount(0);
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await ownerDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(proofBanner).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(1);

  // 3c. 403 with same session on `Check for new runs` renders one `role="alert"` banner and no scheduled-runs Retry button.
  scheduleBehavior = "fail-403";
  await proof.getByRole("button", { name: "Check for new runs" }).click();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  await expect(remediation.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);

  // 4. Non-scheduled check failed Refresh -> single alert with Retry -> 403 on Retry clears Retry -> Refresh recovers.
  remediationBehavior = "empty";
  scheduleBehavior = "empty-ok";
  await remediation.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(ownership).toHaveCount(0);
  await expect(remediation.getByRole("alert")).toHaveCount(0);

  remediationBehavior = "fail-503";
  await remediation.getByRole("button", { name: "Refresh", exact: true }).click();
  const nonSchedBanner = remediation.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  await expect(nonSchedBanner).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  const nonSchedRetry = nonSchedBanner.getByRole("button", { name: "Retry", exact: true });
  await expect(nonSchedRetry).toBeEnabled();

  remediationBehavior = "fail-403";
  await nonSchedRetry.click();
  await expect(remediation.getByRole("alert")).toHaveCount(1);
  await expect(remediation.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);

  remediationBehavior = "empty";
  await remediation.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

async function routeOperatorRemediation(page: Page, tasks: RemediationTask[]) {
  const access = { ...scope, role: "operator" } as const;
  await page.route("**/api/overview", (route) => route.fulfill({ json: toOverview(allChecks, access) }));
  await routeChecks(page, (route) => route.fulfill({ json: { checks: allChecks, access } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: { ...scope, configured: true, requiresScopeRefresh: false, schedule: null, runs: allRuns, nextBefore: null },
  }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({
    json: { ...scope, tasks, nextBefore: null } satisfies RemediationPage,
  }));
}

function unownedTask(id: string, history: RemediationHistoryEntry[]): RemediationTask {
  return {
    id, failureRunId: failedRun.id, failureCheckId: failedCheckId, observedAt: failedAt,
    openedAt: "2026-11-25T02:00:00Z", assignedAt: "2026-11-25T02:15:00Z",
    ownerMemberId: null, owner: null, proof: null, history, historyTruncated: false,
  };
}

test("a task whose owner left says No owner on Evidence and Overview, even when that owner has rejoined", async ({ page }) => {
  // Marco owned the task, was removed, and joined again: the task has no owner, yet the server finds
  // him in the workspace again and sends his assignment with `active: true`.
  const rejoined = person("operator-2", "Marco Alvarez", true);
  const task = unownedTask("110", [{
    kind: "assigned", taskId: "110", actorMemberId: "operator-1", actor: named("operator-1"),
    ownerMemberId: rejoined.id, owner: rejoined, proofRunId: null, proofCheckId: null,
    recordedAt: "2026-11-25T02:15:00Z",
  }]);
  await routeOperatorRemediation(page, [task]);

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const ownership = remediation.getByRole("region", { name: "Ownership", exact: true });
  await expect(ownership.getByRole("button", { name: "Assign new owner" })).toBeVisible();
  await expect(ownership.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);
  await expect(ownership.locator(".oc-person", { hasText: "Marco Alvarez" })).toHaveCount(0);
  await expect(ownership).not.toContainText("Left the workspace");

  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  const card = section.getByRole("listitem").filter({ hasText: "Task 110" });
  await expect(card.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);
  await expect(card).not.toContainText("Left the workspace");
});

test("the Evidence timeline names a former owner who rejoined as a member, as the server reports them", async ({ page }) => {
  const rejoined = person("operator-2", "Marco Alvarez", true);
  await routeOperatorRemediation(page, [unownedTask("115", [{
    kind: "assigned", taskId: "115", actorMemberId: "operator-1", actor: named("operator-1"),
    ownerMemberId: rejoined.id, owner: rejoined, proofRunId: null, proofCheckId: null,
    recordedAt: "2026-11-25T02:15:00Z",
  }])]);

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const timeline = page.getByRole("region", { name: "Remediation", exact: true })
    .getByRole("list", { name: "Remediation timeline" });
  await expect(timeline.locator(".oc-person", { hasText: "Marco Alvarez" })).toHaveCount(1);
  await expect(timeline).not.toContainText("Left the workspace");
});

test("the Ownership card does not say a former owner who rejoined is out of the workspace", async ({ page }) => {
  const rejoined = person("operator-2", "Marco Alvarez", true);
  await routeOperatorRemediation(page, [unownedTask("116", [{
    kind: "assigned", taskId: "116", actorMemberId: "operator-1", actor: named("operator-1"),
    ownerMemberId: rejoined.id, owner: rejoined, proofRunId: null, proofCheckId: null,
    recordedAt: "2026-11-25T02:15:00Z",
  }])]);

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const ownership = page.getByRole("region", { name: "Remediation", exact: true })
    .getByRole("region", { name: "Ownership", exact: true });
  await expect(ownership.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);
  await expect(ownership.getByRole("button", { name: "Assign new owner" })).toBeVisible();
  // He is a member again; only the task has no owner.
  await expect(ownership).not.toContainText("no longer a workspace member");
  await expect(ownership).not.toContainText("Left the workspace");
});

test("a signed-in member who owned a task and rejoined never reads as having left", async ({ page }) => {
  // Priya is signed in. She was the owner, was removed, and joined again: the task has no owner, and
  // the server sends her in the history as an active member.
  const self = named(scope.memberId);
  await routeOperatorRemediation(page, [unownedTask("117", [{
    kind: "assigned", taskId: "117", actorMemberId: self.id, actor: self,
    ownerMemberId: self.id, owner: self, proofRunId: null, proofCheckId: null,
    recordedAt: "2026-11-25T02:15:00Z",
  }])]);

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const ownership = remediation.getByRole("region", { name: "Ownership", exact: true });
  await expect(ownership.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);
  const timeline = remediation.getByRole("list", { name: "Remediation timeline" });
  const people = timeline.locator(".oc-person", { hasText: "Priya Shah" });
  await expect(people).toHaveCount(2);
  for (const entry of await people.all()) {
    await expect(entry).toContainText("You");
    await expect(entry).not.toContainText("Left the workspace");
  }
  await expect(remediation).not.toContainText("Left the workspace");

  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  const card = section.getByRole("listitem").filter({ hasText: "Task 117" });
  await expect(card.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);
  await expect(card).not.toContainText("Left the workspace");
});

/** A task Marco assigned to himself and then verified, whose owner slot is empty because he left. */
function selfAssignedAndVerifiedTask(id: string, marco: ReturnType<typeof person>): RemediationTask {
  return {
    ...unownedTask(id, [
      {
        kind: "verified", taskId: id, actorMemberId: marco.id, actor: marco, ownerMemberId: null, owner: null,
        proofRunId: laterPassedRun.id, proofCheckId: laterPassedCheckId, recordedAt: "2026-11-26T09:10:00Z",
      },
      {
        kind: "assigned", taskId: id, actorMemberId: marco.id, actor: marco,
        ownerMemberId: marco.id, owner: marco, proofRunId: null, proofCheckId: null,
        recordedAt: "2026-11-25T02:15:00Z",
      },
    ]),
    proof: {
      runId: laterPassedRun.id, checkId: laterPassedCheckId, observedAt: laterPassedAt,
      verifiedAt: "2026-11-26T09:10:00Z", verifiedBy: marco.id, verifiedByPerson: marco,
    },
  };
}

test("another operator sees a self-assigned and verified owner who rejoined as a member on every row", async ({ page }) => {
  const marco = person("operator-2", "Marco Alvarez", true);
  await routeOperatorRemediation(page, [selfAssignedAndVerifiedTask("118", marco)]);

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const timeline = remediation.getByRole("list", { name: "Remediation timeline" });
  // Assigned by, owner, and verified by: Marco three times, each the same.
  await expect(timeline.locator(".oc-person", { hasText: "Marco Alvarez" })).toHaveCount(3);
  await expect(remediation).not.toContainText("Left the workspace");
  const ownership = remediation.getByRole("region", { name: "Ownership", exact: true });
  await expect(ownership.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);

  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  const card = section.getByRole("listitem").filter({ hasText: "Task 118" });
  await expect(card.locator(".oc-person", { hasText: "Marco Alvarez" })).toHaveCount(1);
  await expect(card.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);
  await expect(card).not.toContainText("Left the workspace");
});

test("a self-assigned and verified owner who really left reads as having left on every row that names them", async ({ page }) => {
  const marco = person("operator-2", "Marco Alvarez", false);
  await routeOperatorRemediation(page, [selfAssignedAndVerifiedTask("119", marco)]);

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const rows = remediation.getByRole("list", { name: "Remediation timeline" })
    .locator(".oc-person", { hasText: "Marco Alvarez" });
  await expect(rows).toHaveCount(3);
  await expect(rows.filter({ hasText: "Left the workspace" })).toHaveCount(3);

  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  const card = section.getByRole("listitem").filter({ hasText: "Task 119" });
  await expect(card.locator(".oc-person", { hasText: "Marco Alvarez" })).toContainText("Left the workspace");
  await expect(card.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);
});

test("Overview says No owner for a task whose owner was removed, with no second mark", async ({ page }) => {
  const former = person("former-operator", "Dana Okafor", false);
  const task = unownedTask("113", [{
    kind: "assigned", taskId: "113", actorMemberId: "operator-1", actor: named("operator-1"),
    ownerMemberId: former.id, owner: former, proofRunId: null, proofCheckId: null,
    recordedAt: "2026-11-25T02:15:00Z",
  }]);
  await routeOperatorRemediation(page, [task]);

  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  const card = section.getByRole("listitem").filter({ hasText: "Task 113" });
  await expect(card.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);
  await expect(card.getByText("Former operator removed")).toHaveCount(0);
});

test("the Evidence timeline says a removed owner left once, in the owner's own mark", async ({ page }) => {
  const former = person("former-operator", "Dana Okafor", false);
  const task = unownedTask("114", [{
    kind: "assigned", taskId: "114", actorMemberId: "operator-1", actor: named("operator-1"),
    ownerMemberId: former.id, owner: former, proofRunId: null, proofCheckId: null,
    recordedAt: "2026-11-25T02:15:00Z",
  }]);
  await routeOperatorRemediation(page, [task]);

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const timeline = remediation.getByRole("list", { name: "Remediation timeline" });
  const entry = timeline.getByRole("listitem").filter({ has: page.locator(".oc-person", { hasText: "Dana Okafor" }) });
  await expect(entry.locator(".oc-person", { hasText: "Dana Okafor" })).toContainText("Left the workspace");
  await expect(entry.getByText("Left the workspace")).toHaveCount(1);
  await expect(entry).not.toContainText("subsequently removed");
});

test("a task with no owner and no assignment on record says No owner instead of an empty owner", async ({ page }) => {
  await routeOperatorRemediation(page, [unownedTask("111", [])]);

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const ownership = remediation.getByRole("region", { name: "Ownership", exact: true });
  await expect(ownership.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);

  await page.goto("/");
  const section = page.getByRole("region", { name: "GitHub remediations", exact: true });
  const card = section.getByRole("listitem").filter({ hasText: "Task 111" });
  await expect(card.locator(".oc-person").getByText("No owner", { exact: true })).toHaveCount(1);
  await expect(card.getByText("Former operator removed")).toHaveCount(0);
});

test("reassigning names the current owner in the owner picker before the member list loads", async ({ page }) => {
  const owned: RemediationTask = {
    id: "112", failureRunId: failedRun.id, failureCheckId: failedCheckId, observedAt: failedAt,
    openedAt: "2026-11-25T02:00:00Z", assignedAt: "2026-11-25T02:15:00Z",
    ownerMemberId: "operator-1", owner: named("operator-1"), proof: null,
    history: [{
      kind: "assigned", taskId: "112", actorMemberId: "operator-1", actor: named("operator-1"),
      ownerMemberId: "operator-1", owner: named("operator-1"), proofRunId: null, proofCheckId: null,
      recordedAt: "2026-11-25T02:15:00Z",
    }],
    historyTruncated: false,
  };
  await routeOperatorRemediation(page, [owned]);
  // The member list never answers, so only what the task already names can label the owner.
  await page.route("**/api/workspace/members?*", () => new Promise(() => undefined));

  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  const owner = chosenPerson(await openOwnerChange(page, remediation), "Remediation owner");
  await expect(owner).toHaveText("Priya Shah");
  await expect(owner).not.toContainText("operator-1");
});

test("the owner dialog asks for one field and marks nothing as required", async ({ page }) => {
  const owned: RemediationTask = {
    ...unownedTask("128", []), ownerMemberId: "operator-1", owner: named("operator-1"),
  };
  await routeOperatorRemediation(page, [owned]);
  await page.goto(`/?view=evidence&check=${failedCheckId}`);
  const form = await openOwnerChange(page, page.getByRole("region", { name: "Remediation", exact: true }));
  await expect(form.getByRole("combobox", { name: /Remediation owner/ })).toBeVisible();
  await expect(form).not.toContainText("Required");
});
