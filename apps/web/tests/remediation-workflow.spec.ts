import { expect, test, type Locator, type Page } from "@playwright/test";

import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type {
  AssignRemediationRequest,
  RemediationHistoryEntry,
  RemediationPage,
  RemediationTask,
  ScheduleRun,
} from "../src/remediation";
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

test("reuses stable requestId across retries, rotates on target/success, separates no-op receipts from history, and verifies later proof", async ({ page }) => {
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
});


test("keeps remediation read-only for reviewers without calling operator-only APIs", async ({ page }) => {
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

  await page.goto("/");
  await expect(page.getByRole("region", { name: "GitHub remediations", exact: true })).toHaveCount(0);
  expect(remediationRequests).toBe(0);
});
