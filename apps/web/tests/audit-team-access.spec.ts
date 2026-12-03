import { expect, test, type Page } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";
import {
  mockOperatorWorld, mockReviewerWorld, northwindWorld, operator, reviewerEngagements,
} from "./support/auditTeamMocks";

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

test("operator creates an engagement in a drawer with an access window and a lead chosen by name", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.goto("/?view=engagements");

  const list = page.getByRole("table", { name: "Engagements" });
  await expect(list.getByText("2 reviewers")).toBeVisible();
  await expect(list.getByText("1 reviewer · 1 removed")).toBeVisible();

  const create = page.getByRole("button", { name: "Create engagement" });
  await create.click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await expect(drawer).toBeVisible();
  await expectAccessible(page);

  await drawer.getByLabel("Engagement title").fill("FY2027 SOC 2 Type I");
  await drawer.getByLabel("Audit period start").fill("2026-11-01");
  await drawer.getByLabel("Audit period end").fill("2026-12-01");
  await drawer.getByLabel("Access starts").fill("2027-01-04");
  await drawer.getByLabel("Access ends").fill("2027-03-31");
  await drawer.getByRole("combobox", { name: /Lead reviewer/ }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await drawer.getByRole("button", { name: "Select Production change approval" }).click();
  await drawer.getByRole("button", { name: "Create engagement" }).click();

  await expect(drawer).toHaveCount(0);
  const created = world.writes.find(({ path }) => path === "/api/audit-engagements")!.body;
  expect(created).toMatchObject({
    workspaceId: operator.workspaceId, memberId: operator.memberId, title: "FY2027 SOC 2 Type I",
    periodFrom: "2026-11-01", periodUntil: "2026-12-01", accessStartsOn: "2027-01-04", accessEndsOn: "2027-03-31",
    reviewerMemberId: "priya-shah",
  });
  await expect(page.getByRole("heading", { name: "FY2027 SOC 2 Type I" })).toBeVisible();
});

test("operator releases, invites with a one-time code shown once, removes a reviewer, extends with a reason and completes", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.goto("/?view=engagements&engagement=eng-1");
  const detail = page.locator("#engagement-detail");
  await expect(detail.getByRole("heading", { name: "FY2026 SOC 2 Type II" })).toBeVisible();
  await expect(detail.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);

  await detail.getByRole("button", { name: "Release to audit team" }).click();
  await expect(detail.getByRole("button", { name: "Release to audit team" })).toHaveCount(0);
  expect(world.writes.map(({ path }) => path)).toContain("/api/audit-engagements/eng-1/release");

  await detail.getByRole("button", { name: "Invite reviewer" }).click();
  const invite = page.getByRole("dialog", { name: "Invite reviewer" });
  await invite.getByRole("radio", { name: "New person" }).check();
  await invite.getByLabel("Name").fill("Daniel Okafor");
  await invite.getByLabel(/Email/).fill("daniel.okafor@halden.example");
  await invite.getByRole("button", { name: "Invite reviewer" }).click();
  const inviteBody = world.writes.find(({ path }) => path.endsWith("/reviewers"))!.body;
  expect(inviteBody).toMatchObject({ lead: false, person: { kind: "new", displayName: "Daniel Okafor" } });
  expect(String((inviteBody.person as Record<string, string>).newMemberId)).toMatch(/^[a-z0-9_-]{1,64}$/);

  const codeDialog = page.getByRole("alertdialog", { name: "Sign-in code for Daniel Okafor" });
  await expect(codeDialog.getByText("ab".repeat(32))).toBeVisible();
  await expect(codeDialog.getByRole("button", { name: "Done" })).toBeDisabled();
  await codeDialog.getByLabel("I stored this sign-in code").check();
  await codeDialog.getByRole("button", { name: "Done" }).click();
  await expect(page.getByText("ab".repeat(32))).toHaveCount(0);
  expect(page.url()).not.toContain("ab".repeat(32));

  await detail.getByRole("button", { name: "Actions for Mina Kaya" }).click();
  await page.getByRole("menuitem", { name: "Remove reviewer" }).click();
  const remove = page.getByRole("alertdialog");
  await expect(remove.getByRole("button", { name: "Cancel" })).toBeFocused();
  await remove.getByRole("button", { name: "Remove reviewer" }).click();
  await expect(remove).toHaveCount(0);
  expect(world.writes.map(({ path }) => path)).toContain("/api/audit-engagements/eng-1/reviewers/mina-kaya/remove");
  await expect(detail.getByText(/Removed on 4 Dec 2026 by Ilker Yoru/)).toBeVisible();

  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Extend access" }).click();
  const extend = page.getByRole("dialog", { name: "Extend access" });
  await extend.getByLabel("New last day of access").fill("2027-04-30");
  await extend.getByRole("button", { name: "Extend access" }).click();
  await expect(extend).toBeVisible();
  expect(world.writes.some(({ path }) => path.endsWith("/access"))).toBe(false);
  await extend.getByLabel("Reason").fill("Fieldwork moved by two weeks at the auditor's request.");
  await extend.getByRole("button", { name: "Extend access" }).click();
  await expect(extend).toHaveCount(0);
  expect(world.writes.find(({ path }) => path.endsWith("/access"))!.body).toMatchObject({
    accessEndsOn: "2027-04-30", reason: "Fieldwork moved by two weeks at the auditor's request.",
  });

  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Complete engagement" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Complete engagement" }).click();
  await expect(detail.getByText("Engagement completed")).toBeVisible();
  await expect(detail.getByRole("button", { name: "Invite reviewer" })).toHaveCount(0);
  await expect(detail.getByRole("button", { name: /Actions for/ })).toHaveCount(0);
  // Focus went back to the menu button, whose tooltip fades in after a delay; scan the settled page.
  await detail.getByRole("heading", { name: "FY2026 SOC 2 Type II" }).click();
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await expectAccessible(page);
});

test("a reviewer with one engagement lands on it, with several on a list that counts what needs them", async ({ page }) => {
  await mockReviewerWorld(page, reviewerEngagements(1));
  await page.goto("/?view=engagements");
  await expect(page.getByRole("heading", { name: "FY2026 SOC 2 Type II" })).toBeVisible();

  const several = await page.context().newPage();
  await mockReviewerWorld(several, reviewerEngagements(2));
  await several.goto("/?view=engagements");
  const start = several.getByRole("region", { name: "Your engagements" });
  await expect(start.getByText("12 items to review")).toBeVisible();
  await expect(start.getByText("3 items to review")).toBeVisible();
  await expect(start.getByText("Invited by Ilker Yoru").first()).toBeVisible();
  await expectAccessible(several);
  await start.getByRole("button", { name: "PCI DSS readiness review" }).click();
  await expect(several).toHaveURL(/engagement=eng-3/);
  await expect(several.getByRole("heading", { name: "PCI DSS readiness review" })).toBeVisible();
});

test("a reviewer whose access ended is told why at sign-in", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({
    status: 401,
    json: {
      error: "access_ended",
      accessEnded: { engagementTitle: "FY2026 SOC 2 Type II", endedOn: "2027-03-31", reason: "ended", invitedByDisplayName: "Ilker Yoru" },
    },
  }));
  await page.goto("/");
  const banner = page.getByRole("alert").filter({ hasText: "FY2026 SOC 2 Type II" });
  await expect(banner).toContainText("31 Mar 2027");
  await expect(banner).toContainText("Ilker Yoru");
  await expectAccessible(page);

  const redirected = await page.context().newPage();
  await redirected.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "unauthenticated" } }));
  await redirected.goto("/?signIn=access_ended");
  await expect(redirected.getByRole("alert").filter({ hasText: "audit access has ended" })).toBeVisible();
});
