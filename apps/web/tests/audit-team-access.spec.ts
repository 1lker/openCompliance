import { expect, test } from "@playwright/test";
import {
  mockOperatorWorld, mockReviewerWorld, northwindWorld, reviewerEngagements,
} from "./support/auditTeamMocks";

test("operator releases, invites with a one-time code shown once, removes a reviewer, extends with a reason and completes", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.goto("/?view=engagements&engagement=eng-1&section=team");
  const detail = page.locator("#engagement-detail");
  await expect(detail.getByRole("heading", { name: "FY2026 SOC 2 Type II" })).toBeVisible();
  await expect(detail.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);

  await detail.getByRole("button", { name: "Release to audit team" }).click();
  const release = page.getByRole("alertdialog", { name: "Release FY2026 SOC 2 Type II to the audit team?" });
  await expect(release).toContainText("from 4 Jan 2027 to 31 Mar 2027");
  await expect(release).toContainText("cannot be undone");
  await expect(release.getByRole("button", { name: "Cancel" })).toBeFocused();
  await release.getByRole("button", { name: "Cancel" }).click();
  expect(world.writes.map(({ path }) => path)).not.toContain("/api/audit-engagements/eng-1/release");
  await detail.getByRole("button", { name: "Release to audit team" }).click();
  await release.getByRole("button", { name: "Release" }).click();
  await expect(detail.getByRole("button", { name: "Release to audit team" })).toHaveCount(0);
  expect(world.writes.map(({ path }) => path)).toContain("/api/audit-engagements/eng-1/release");
  // Access starts on 4 Jan 2027, so the released engagement says when the team can open it.
  await expect(detail.getByText("Released · access from 4 Jan 2027")).toBeVisible();

  await detail.getByRole("button", { name: "Invite reviewer" }).click();
  const invite = page.getByRole("dialog", { name: "Invite reviewer" });
  await invite.getByRole("radio", { name: "New person" }).check();
  await invite.getByLabel(/^Name/i).fill("Daniel Okafor");
  await invite.getByLabel(/Email/).fill("daniel.okafor@halden.example");
  await invite.getByRole("button", { name: "Invite reviewer" }).click();
  const inviteBody = world.writes.find(({ path }) => path.endsWith("/reviewers"))!.body;
  expect(inviteBody).toMatchObject({ lead: false, person: { kind: "new", displayName: "Daniel Okafor" } });
  expect(String((inviteBody.person as Record<string, string>).newMemberId)).toMatch(/^[a-z0-9_-]{1,64}$/);

  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Daniel Okafor" });
  await expect(codeDialog.getByText("ab".repeat(32))).toBeVisible();
  await expect(codeDialog.getByRole("button", { name: "Done" })).toBeDisabled();
  await codeDialog.getByLabel(/^I copied this link/i).check();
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
  await extend.getByRole("combobox", { name: "New last day of access" }).fill("2027-04-30");
  await expect(extend.getByRole("button", { name: "Extend access" })).toBeDisabled();
  await expect(extend.locator("form").getByRole("status").filter({ hasText: /\S/ })).toBeVisible();
  expect(world.writes.some(({ path }) => path.endsWith("/access"))).toBe(false);
  await extend.getByRole("textbox", { name: "Reason" }).fill("Fieldwork moved by two weeks at the auditor's request.");
  await extend.getByRole("button", { name: "Extend access" }).click();
  await expect(extend).toHaveCount(0);
  expect(world.writes.find(({ path }) => path.endsWith("/access"))!.body).toMatchObject({
    accessEndsOn: "2027-04-30", reason: "Fieldwork moved by two weeks at the auditor's request.",
  });

  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Complete engagement" }).click();
  const complete = page.getByRole("alertdialog").getByRole("button", { name: "Complete engagement" });
  await complete.click();
  await expect(detail.getByText("Engagement completed")).toBeVisible();
  await expect(detail.getByRole("button", { name: "Invite reviewer" })).toHaveCount(0);
  await expect(detail.getByRole("button", { name: /Actions for/ })).toHaveCount(0);
});

test("a reviewer lands on their engagement list with counts and opens an engagement by link", async ({ page }) => {
  await mockReviewerWorld(page, reviewerEngagements(1));
  await page.goto("/?view=engagements");
  const singleStart = page.getByRole("region", { name: "Your engagements" });
  const singleLink = singleStart.getByRole("link", { name: "FY2026 SOC 2 Type II", exact: true });
  await expect(singleLink).toHaveAttribute("href", "/audits/engagements?engagement=eng-1");
  await singleLink.click();
  await expect(page).toHaveURL(/engagement=eng-1/);
  await expect(page.getByRole("heading", { name: "FY2026 SOC 2 Type II" })).toBeVisible();

  const several = await page.context().newPage();
  await mockReviewerWorld(several, reviewerEngagements(2));
  await several.goto("/?view=engagements");
  const start = several.getByRole("region", { name: "Your engagements" });
  await expect(start.getByText("12 items to review")).toBeVisible();
  await expect(start.getByText("3 items to review")).toBeVisible();
  await expect(start.getByText("Invited by Ilker Yoru").first()).toBeVisible();
  const targetLink = start.getByRole("link", { name: "PCI DSS readiness review", exact: true });
  await expect(targetLink).toHaveAttribute("href", "/audits/engagements?engagement=eng-3");
  await targetLink.click();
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

  const removed = await page.context().newPage();
  await removed.route("**/api/session", (route) => route.fulfill({
    status: 401,
    json: {
      error: "access_ended",
      accessEnded: { engagementTitle: null, endedOn: "2026-12-04", reason: "removed", invitedByDisplayName: "Ilker Yoru" },
    },
  }));
  await removed.goto("/");
  const neutral = removed.getByRole("alert").filter({ hasText: "Your audit access has ended" });
  await expect(neutral).toContainText("You were removed from this audit's team and your access ended on 4 Dec 2026");

  const redirected = await page.context().newPage();
  await redirected.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "unauthenticated" } }));
  await redirected.goto("/?signIn=access_ended");
  await expect(redirected.getByRole("alert").filter({ hasText: "audit access has ended" })).toBeVisible();
});
