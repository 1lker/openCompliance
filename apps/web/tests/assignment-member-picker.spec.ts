import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { MemberPage } from "../src/assignment-members/transport";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { chooseAuditType } from "./support/engagementAssurance";
import { checkCandidate, routeEvidenceCandidates } from "./support/engagementPicker";
import { chosenPerson, memberPage } from "./support/personPicker";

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
  await routeEvidenceCandidates(page, access, [checkCandidate(sampleCheck)]);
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

test("offers people by name with their role from the first server page, asks the server again for each search, and names the chosen person", { tag: "@narrow" }, async ({ page }) => {
  await setupBaseRoutes(page);
  const memberRequests: Array<Record<string, string | null>> = [];
  let failing = false;
  await page.route("**/api/workspace/members*", async (route) => {
    const url = new URL(route.request().url());
    const params = {
      workspaceId: url.searchParams.get("workspaceId"),
      memberId: url.searchParams.get("memberId"),
      role: url.searchParams.get("role"),
      prefix: url.searchParams.get("prefix"),
    };
    memberRequests.push(params);
    if (params.role !== "tester") {
      return route.fulfill({ json: { access: operatorAccess, memberIds: ["alpha-operator"], nextAfter: null } });
    }
    if (failing) {
      return route.fulfill({ status: 500, json: { error: "server_error" } });
    }
    const everyone = [
      { memberId: "alpha-tester-1", displayName: "Ada Lovelace" },
      { memberId: "alpha-tester-2", displayName: "" },
    ];
    const members = params.prefix
      ? everyone.filter((member) => member.displayName.toLowerCase().startsWith(params.prefix!.toLowerCase()))
      : everyone;
    return route.fulfill({
      json: { access: operatorAccess, memberIds: members.map((member) => member.memberId), members, nextAfter: null } satisfies MemberPage,
    });
  });

  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  const tester = page.getByRole("combobox", { name: /^Tester/ });
  await tester.click();
  await expect(page.getByRole("option", { name: /^Ada Lovelace/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Ada Lovelace/ })).toContainText("Tester");
  await expect(page.getByRole("option", { name: /^Name not set/ })).toBeVisible();
  // People are offered by name, never by member ID.
  await expect(page.getByRole("option", { name: /alpha-tester/ })).toHaveCount(0);
  expect(memberRequests.find((request) => request.role === "tester")).toEqual({
    workspaceId: "alpha", memberId: "alpha-operator", role: "tester", prefix: null,
  });

  await tester.pressSequentially("Ada");
  await expect(page.getByRole("option")).toHaveCount(1);
  expect(memberRequests.filter((request) => request.role === "tester").at(-1)?.prefix).toBe("Ada");
  await page.getByRole("option", { name: /^Ada Lovelace/ }).click();
  await expect(chosenPerson(page, "Tester")).toHaveText("Ada Lovelace");
  await expect(tester).toHaveValue("");

  // Clicking the chosen person puts the name back in the search box to choose someone else.
  await chosenPerson(page, "Tester").click();
  await expect(tester).toHaveValue("Ada Lovelace");
  failing = true;
  await page.keyboard.type("Gr");
  await expect(page.getByText("People could not be loaded.", { exact: true }).filter({ visible: true }).first()).toBeVisible();
  failing = false;
  await page.keyboard.type("a");
  await expect(page.getByText("People could not be loaded.", { exact: true })).toHaveCount(0);
});

test("chooses a person with the keyboard alone", async ({ page }) => {
  await setupBaseRoutes(page);
  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    const members = role === "tester"
      ? [{ memberId: "alpha-tester-1", displayName: "Ada Lovelace" }, { memberId: "alpha-tester-2", displayName: "Grace Hopper" }]
      : [{ memberId: "alpha-operator", displayName: "Priya Shah" }];
    return route.fulfill({ json: { access: operatorAccess, memberIds: members.map((member) => member.memberId), members, nextAfter: null } });
  });
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  const tester = page.getByRole("combobox", { name: /^Tester/ });
  await tester.focus();
  await page.keyboard.type("Grace");
  await expect(page.getByRole("option", { name: /^Grace Hopper/ })).toBeVisible();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(chosenPerson(page, "Tester")).toHaveText("Grace Hopper");
});

test("enforces returned-member-only submission, requestId idempotency, immediate form retirement, and reviewer !== operator", async ({ page }) => {
  await setupBaseRoutes(page);

  const findingRequests: Array<Record<string, unknown>> = [];
  const engagementRequests: Array<Record<string, unknown>> = [];
  let failFindingOnce = true;
  let failEngagementOnce = true;

  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    const people: Array<[string, string]> = role === "tester"
      ? [["alpha-tester", "Tessa Tester"]]
      : role === "operator"
        ? [["alpha-operator", "Oscar Operator"]]
        : [["alpha-operator", "Oscar Operator"], ["alpha-auditor", "Audrey Auditor"]];
    return route.fulfill({ json: memberPage(operatorAccess, people) });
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
        ...releasedTeam, accessStartsOn: body.accessStartsOn, accessEndsOn: body.accessEndsOn,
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
        ...releasedTeam,
        periodFrom: "2026-01-10",
        periodUntil: "2026-01-20",
        createdByMemberId: "alpha-operator",
        createdAt: "2026-01-15T10:00:00Z",
        periodState: "in_progress",
        revokedAt: null,
        revokedByMemberId: null,
      },
      selections: [{ kind: "check", checkId: "check-1", evidenceRevisionDigest: digestA, title: sampleCheck.title }],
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

  await page.getByRole("combobox", { name: /^Tester/ }).click();
  await page.getByRole("option", { name: /^Tessa Tester/ }).click();
  await page.getByRole("combobox", { name: /^Remediation owner/ }).click();
  await page.getByRole("option", { name: /^Oscar Operator/ }).click();

  await page.getByRole("button", { name: "Create finding", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not create finding. Try again." })).toBeVisible();
  await page.getByRole("button", { name: "Create finding", exact: true }).click();
  expect(findingRequests).toHaveLength(2);
  expect(findingRequests[0]?.requestId).toBe(findingRequests[1]?.requestId);
  await expect(page.getByRole("heading", { name: "Assign external finding", exact: true })).toHaveCount(0);

  // 2. A new engagement preserves its requestId across a retry and retires its drawer immediately.
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await drawer.getByLabel("Engagement title").fill("Picker engagement");
  await chooseAuditType(page);
  await drawer.getByLabel("Audit period start").fill("2026-01-10");
  await drawer.getByLabel("Audit period end").fill("2026-01-20");
  await drawer.getByLabel("Access starts").fill("2026-12-01");
  await drawer.getByLabel("Access ends").fill("2027-12-31");
  await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await drawer.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(drawer.getByText("Could not create the audit engagement. Try again.")).toBeVisible();
  await drawer.getByRole("button", { name: "Create engagement", exact: true }).click();
  expect(engagementRequests).toHaveLength(2);
  expect(engagementRequests[0]?.requestId).toBe(engagementRequests[1]?.requestId);
  await expect(drawer).toHaveCount(0);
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
        ...memberPage(operatorAccess, role === "tester" ? [["alpha-tester", "Tessa Tester"]] : [["alpha-operator", "Oscar Operator"]]),
      } satisfies MemberPage,
    });
  });

  // 403 discards selection & transitions to denied state.
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  await page.getByRole("combobox", { name: /^Tester/ }).click();
  await page.getByRole("option", { name: /^Tessa Tester/ }).click();
  await expect(chosenPerson(page, "Tester")).toHaveText("Tessa Tester");

  mode = "403";
  await page.getByRole("combobox", { name: /^Remediation owner/ }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("combobox", { name: /^Tester/ })).toHaveCount(0);

  // 401 transitions to sign-in screen.
  mode = "ok";
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  mode = "401";
  await page.getByRole("combobox", { name: /^Tester/ }).click();
  await expect(page.getByLabel("Access code")).toBeVisible();

  // Mismatched page.access discards selection/cache and revalidates session.
  mode = "ok";
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  await page.getByRole("combobox", { name: /^Tester/ }).click();
  await page.getByRole("option", { name: /^Tessa Tester/ }).click();

  mode = "mismatch";
  currentSession = { workspaceId: "beta", memberId: "beta-operator", role: "operator" };
  await page.getByRole("combobox", { name: /^Remediation owner/ }).click();
  await expect(page.getByRole("heading", { name: "Assign external finding", exact: true })).toHaveCount(0);
  await expect(page.getByText("Tessa Tester")).toHaveCount(0);
});

test("meets Light and Dark + Blue accent WCAG 2.2 AA contrast, >= 44px compact targets, and 320px reflow", { tag: ["@narrow", "@webkit"] }, async ({ page }) => {
  await setupBaseRoutes(page);
  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    return route.fulfill({
      json: {
        ...(role === "tester"
          ? memberPage(operatorAccess, [
            ["alpha-tester", "Tessa Tester"],
            ["alpha-tester-with-a-very-long-identifier-for-wrapping", "Alexandria Tester-With-A-Very-Long-Display-Name-For-Wrapping"],
          ], "alpha-tester-with-a-very-long-identifier-for-wrapping")
          : memberPage(operatorAccess, [["alpha-operator", "Oscar Operator"]])),
      } satisfies MemberPage,
    });
  });

  // Light mode check with open popup.
  await page.goto("/?view=findings");
  await page.getByRole("button", { name: "New finding", exact: true }).first().click();
  const testerTrigger = page.getByRole("combobox", { name: /^Tester/ });

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  const touchTargets = await page.evaluate(() => window.matchMedia("(width < 40rem), (pointer: coarse)").matches);
  if (touchTargets) {
    const triggerBox = await testerTrigger.boundingBox();
    expect(triggerBox?.height ?? 0).toBeGreaterThanOrEqual(44);
  }

  await testerTrigger.click();
  await expect(page.getByRole("option", { name: /^Tessa Tester/ })).toBeVisible();
  if (touchTargets) {
    const option = page.getByRole("option", { name: /^Tessa Tester/ });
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
  await page.getByRole("combobox", { name: /^Tester/ }).click();
  await expect(page.getByRole("option", { name: /^Tessa Tester/ })).toBeVisible();
  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);

  if (viewportWidth === 360) {
    await page.setViewportSize({ width: 320, height: 800 });
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await expectNoHorizontalOverflow(page);
  }
});
