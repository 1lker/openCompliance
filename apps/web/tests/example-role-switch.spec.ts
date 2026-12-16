import { expect, test, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type ExampleRoster = components["schemas"]["ExampleRoster"];

const workspaceId = "approval-example";
const roster = {
  workspaceId,
  readOnly: false,
  members: [
    { memberId: "example-operator", displayName: "Priya Shah", role: "operator" },
    { memberId: "example-reviewer", displayName: "Daniel Okafor", role: "reviewer" },
    { memberId: "example-tester", displayName: "Lena Fischer", role: "tester" },
    { memberId: "example-participant", displayName: "Marco Alvarez", role: "participant" },
  ],
} satisfies ExampleRoster;
const operator = { workspaceId, memberId: "example-operator", role: "operator" } satisfies WorkspaceAccess;

async function mockWorkspace(page: Page, { access, rosterStatus = 200 }: {
  access?: WorkspaceAccess;
  rosterStatus?: number;
}) {
  await page.route("**/api/session", (route) => access
    ? route.fulfill({ json: access })
    : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => rosterStatus === 200
    ? route.fulfill({ json: roster })
    : route.fulfill({ status: rosterStatus, json: { error: "not_found" } }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      access, total: 0, passed: 0, failed: 0, insufficientEvidence: 0,
      repositoryCount: 0, latestCheckedAt: null, recentChecks: [],
    },
  }));
}

async function accountArea(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await navigationToggle(page).click();
    return page.getByRole("dialog", { name: "Navigation" });
  }
  return page.getByRole("navigation", { name: "Workspace navigation" });
}

test("enters a roster role from the sign-in page and lands on its start screen", async ({ page }) => {
  await mockWorkspace(page, {});
  const switched: unknown[] = [];
  await page.route("**/api/example/session", (route) => {
    switched.push(route.request().postDataJSON());
    return route.fulfill({ status: 204 });
  });

  await page.goto("/");
  const chooser = page.getByRole("region", { name: "Example workspace" });
  await expect(chooser.getByRole("button")).toHaveCount(roster.members.length);
  await expect(page.getByLabel("Sign-in link or code")).toBeVisible();

  for (const role of ["Operator", "Reviewer", "Tester", "Participant"]) {
    await expect(chooser.getByRole("button", { name: new RegExp(`·\\s*${role}`) })).toHaveCount(0);
    await expect(chooser.getByRole("button", { name: new RegExp(`\\b${role}\\b`) })).toHaveCount(1);
  }
  const reviewer = chooser.getByRole("button", { name: /\bReviewer\b/ });
  await expect(reviewer).toHaveAccessibleName(/Daniel Okafor\s+Reviewer/);
  expect(await reviewer.ariaSnapshot()).not.toContain("·");

  const navigation = page.waitForURL(/\/my-work$/);
  await reviewer.click();
  await navigation;
  expect(switched).toEqual([{ memberId: "example-reviewer" }]);
});

test("keeps the current session and reports a refused switch", async ({ page }) => {
  await mockWorkspace(page, {});
  await page.route("**/api/example/session", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/");
  const chooser = page.getByRole("region", { name: "Example workspace" });
  await chooser.getByRole("button", { name: /Lena Fischer\s+Tester/ }).click();
  await expect(chooser.getByRole("alert")).toBeVisible();
  await expect(page).toHaveURL(/\/$/);
  await expect(chooser.getByRole("button", { name: /Lena Fischer\s+Tester/ })).toBeEnabled();
});

test("shows no role switch or example marker outside the example mode", async ({ page }) => {
  await mockWorkspace(page, { rosterStatus: 404 });
  await page.goto("/");
  await expect(page.getByLabel("Sign-in link or code")).toBeVisible();
  await expect(page.getByRole("region", { name: "Example workspace" })).toHaveCount(0);

  await page.unrouteAll({ behavior: "ignoreErrors" });
  await mockWorkspace(page, { access: operator, rosterStatus: 404 });
  await page.goto("/");
  const area = await accountArea(page);
  const trigger = area.getByRole("button", { name: "Operator" });
  await expect(trigger).toBeVisible();
  await expect(area.getByText("Example workspace", { exact: true })).toHaveCount(0);
  await trigger.click();
  await expect(page.getByRole("menuitem", { name: "Appearance", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Switch role", exact: true })).toHaveCount(0);
});

test("switches role from the account area with keyboard dismissal and focus return", async ({ page }) => {
  await mockWorkspace(page, { access: operator });
  const switched: unknown[] = [];
  await page.route("**/api/example/session", (route) => {
    switched.push(route.request().postDataJSON());
    return route.fulfill({ status: 204 });
  });

  /** Opens Switch role from the account area, then leaves it with Escape twice: focus returns to the account button. */
  const dismissSwitchRole = async () => {
    const area = await accountArea(page);
    await expect(area.getByText("Example workspace", { exact: true })).toBeVisible();
    const trigger = area.getByRole("button", { name: /Priya Shah/ });
    await expect(trigger).toBeVisible();
    await expect(trigger).toHaveAccessibleName(/Priya Shah/);
    await expect(trigger).toHaveAccessibleName(/\bOperator\b/);
    await expect(area.getByText(operator.memberId)).toHaveCount(0);
    await expect(area.getByText(workspaceId)).toHaveCount(0);
    await trigger.click();
    await page.getByRole("menuitem", { name: "Switch role", exact: true }).click();
    const menu = page.getByRole("menu", { name: "Switch role", exact: true });
    await expect(menu.getByRole("menuitemradio")).toHaveCount(roster.members.length);
    await expect(menu.getByRole("menuitemradio", { checked: true })).toContainText("Priya Shah");
    await expect(menu.getByText(operator.memberId)).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(menu).toBeHidden();
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
    return trigger;
  };
  const wide = page.viewportSize()!;
  // Below 640 px the account area sits in the navigation sheet, where Switch role opens in place of the menu.
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/");
  await dismissSwitchRole();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Navigation" })).toBeHidden();
  await page.setViewportSize(wide);
  const trigger = await dismissSwitchRole();
  expect(switched).toEqual([]);

  await trigger.click();
  await page.getByRole("menuitem", { name: "Switch role", exact: true }).click();
  const navigation = page.waitForURL(/\/my-work$/);
  await page.getByRole("menuitemradio", { name: /Marco Alvarez/ }).click();
  await navigation;
  expect(switched).toEqual([{ memberId: "example-participant" }]);
});

test("a participant entered through the switch can leave from the account area; a direct participant reads no roster", async ({ page }) => {
  const participant = { workspaceId, memberId: "example-participant", role: "participant" } satisfies WorkspaceAccess;
  let access: WorkspaceAccess | undefined = participant;
  const rosterReads: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/example/roster") rosterReads.push(request.url());
  });
  await page.route("**/api/session", (route) => access
    ? route.fulfill({ json: access })
    : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ json: roster }));
  await page.route(/\/api\/policy-acknowledgements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, assignments: [], nextBefore: null } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: { access, asOf: "2026-12-03T09:15:00Z", dueSoonDays: 7,
    groups: Object.fromEntries(["overdue", "dueSoon", "upcoming", "waiting", "noDate"].map((key) => [key, { total: 0, items: [], nextCursor: null }])) } }));
  const switched: unknown[] = [];
  await page.route("**/api/example/session", (route) => {
    switched.push(route.request().postDataJSON());
    return route.fulfill({ status: 204 });
  });

  await page.goto("/?view=assigned-policies");
  await expect(page.getByRole("heading", { name: "Assigned policies", exact: true })).toBeVisible();
  const directArea = await accountArea(page);
  const directTrigger = directArea.getByRole("button", { name: "Participant" });
  await expect(directTrigger).toBeVisible();
  await directTrigger.click();
  await expect(page.getByRole("menuitem", { name: "Appearance", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Switch role", exact: true })).toHaveCount(0);
  await page.keyboard.press("Escape");
  expect(rosterReads).toEqual([]);

  access = undefined;
  await page.goto("/");
  const enter = page.getByRole("region", { name: "Example workspace" }).getByRole("button", { name: /Marco Alvarez\s+Participant/ });
  await expect(enter).toBeEnabled();
  access = participant;
  const arrival = page.waitForURL(/\/my-work$/);
  await enter.click();
  await arrival;
  const area = await accountArea(page);
  await expect(area.getByText("Example workspace", { exact: true })).toBeVisible();
  const trigger = area.getByRole("button", { name: /Marco Alvarez/ });
  await expect(trigger).toBeVisible();
  await expect(trigger).toHaveAccessibleName(/Marco Alvarez/);
  await expect(page.getByText(participant.memberId)).toHaveCount(0);
  await trigger.click();
  await page.getByRole("menuitem", { name: "Switch role", exact: true }).click();
  await expect(page.getByRole("menuitemradio", { checked: true })).toContainText("Marco Alvarez");
  access = operator;
  const departure = page.waitForURL(/\/$/);
  await page.getByRole("menuitemradio", { name: /Priya Shah/ }).click();
  await departure;
  expect(switched).toEqual([{ memberId: "example-participant" }, { memberId: "example-operator" }]);
});

test("names the people in a finding by display name, reads Unknown member where the client has no name and flags only an empty roster name", async ({ page }) => {
  const tester = { workspaceId, memberId: "example-tester", role: "tester" } satisfies WorkspaceAccess;
  const finding = {
    id: "finding-1",
    workspaceId,
    title: "TLS 1.1 enabled on legacy ingress",
    scope: "Verify external TLS termination.",
    createdByMemberId: "example-operator",
    testerMemberId: "example-tester",
    remediationOwnerMemberId: "outside-owner",
    createdAt: "2026-11-10T09:00:00Z",
  };
  const report = {
    id: "report-1",
    findingId: finding.id,
    revisionNumber: 1,
    recordedByMemberId: "example-unnamed",
    assessedOn: "2026-11-12",
    recordedAt: "2026-11-12T10:00:00Z",
    documentReference: "TLS-RPT-001.pdf",
    documentDigest: `sha256:${"a".repeat(64)}`,
    summary: "Confirmed.",
    outcome: "finding_confirmed",
  };
  await mockWorkspace(page, { access: tester });
  await page.route("**/api/example/roster", (route) => route.fulfill({
    json: { ...roster, members: [...roster.members, { memberId: "example-unnamed", displayName: " ", role: "operator" }] },
  }));
  await page.route(/\/api\/external-findings(\/|\?|$)/, (route) => {
    const { pathname } = new URL(route.request().url());
    return pathname === "/api/external-findings"
      ? route.fulfill({ json: { findings: [finding], nextAfter: null } })
      : route.fulfill({ json: { ...finding, reports: [report], nextBeforeRevision: null, reportFileLimits: null } });
  });

  await page.goto("/?view=findings&finding=finding-1");
  const detail = page.locator("#finding-detail");
  await expect(detail.getByText("Lena Fischer")).toBeVisible();
  await expect(detail.getByText("You", { exact: true })).toBeVisible();
  await expect(detail.getByText("Priya Shah")).toBeVisible();
  await expect(detail.getByText("example-tester")).toHaveCount(0);
  await expect(detail.getByText("example-operator")).toHaveCount(0);
  // The client has no name for this member: the record says so in words, never by the ID, and nothing claims a name is missing.
  await expect(detail.getByText("Unknown member")).toBeVisible();
  await expect(detail.getByText("outside-owner")).toHaveCount(0);
  // The roster lists this member with a blank display name: only then does the record say so.
  await expect(detail.getByText("Name not set")).toHaveCount(1);
  await expect(detail.getByText("example-unnamed")).toBeVisible();
});
