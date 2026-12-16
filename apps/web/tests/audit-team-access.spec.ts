import { expect, test, type Page } from "@playwright/test";
import {
  memberRow, mockOperatorWorld, mockReviewerWorld, northwindWorld, operator, priya, reviewerEngagements, reviewerRecord,
} from "./support/auditTeamMocks";
import { routeChecks } from "./support/checkRoutes";
import { chooseAuditType } from "./support/engagementAssurance";
import { continueToEvidence } from "./support/engagementPicker";
import { notifications } from "./support/toast";
import { tieringFixture, vendorFixture } from "./support/vendorFixtures";
import { viewPaths } from "../src/routes/paths";

test("operator creates an engagement in a drawer with an access window and a lead chosen by name", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.goto("/?view=engagements");

  const list = page.getByRole("table", { name: "Engagements" });
  await expect(list.getByText("2 reviewers")).toBeVisible();
  // The removals are a fact of their own, so the line copies and reads without a separator.
  const removedRow = list.getByRole("row").filter({ hasText: "1 removed" });
  await expect(removedRow.getByText("1 reviewer", { exact: true })).toBeVisible();
  await expect(removedRow.getByText("1 removed", { exact: true })).toBeVisible();

  const create = page.getByRole("button", { name: "New engagement" });
  await create.click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await expect(drawer).toBeVisible();

  await drawer.getByLabel("Engagement title").fill("FY2027 SOC 2 Type I");
  await chooseAuditType(page);
  await drawer.getByLabel("Audit period start").fill("2026-11-01");
  await drawer.getByLabel("Audit period end").fill("2026-11-30");
  await drawer.getByLabel("Access starts").fill("2027-01-04");
  await drawer.getByLabel("Access ends").fill("2027-03-31");
  await drawer.getByRole("combobox", { name: /Lead reviewer/ }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await continueToEvidence(drawer);
  await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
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

test("operator shares chosen vendors with the audit team when creating an engagement", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator, tiering: tieringFixture, total: 2, nextBefore: null, owners: [],
      vendors: [vendorFixture("12", "Courier Mail"), vendorFixture("14", "Ledger Cloud")],
    },
  }));
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await drawer.getByLabel("Engagement title").fill("FY2027 vendor review");
  await chooseAuditType(page);
  await drawer.getByLabel("Audit period start").fill("2026-11-01");
  await drawer.getByLabel("Audit period end").fill("2026-11-30");
  await drawer.getByLabel("Access starts").fill("2027-01-04");
  await drawer.getByLabel("Access ends").fill("2027-03-31");

  await drawer.getByRole("button", { name: "Choose vendors" }).click();
  await drawer.getByRole("button", { name: /^Vendors/ }).click();
  await page.getByRole("option", { name: "Ledger Cloud" }).click();
  await page.keyboard.press("Escape");
  await expect(drawer.getByRole("region", { name: "Vendors" })).toContainText("1 selected");

  await continueToEvidence(drawer);
  await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await drawer.getByRole("button", { name: "Create engagement" }).click();
  await expect(drawer).toHaveCount(0);
  const created = world.writes.find(({ path }) => path === "/api/audit-engagements")!.body;
  expect(created).toMatchObject({ vendorIds: ["14"] });
});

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
  await invite.getByLabel("Name").fill("Daniel Okafor");
  await invite.getByLabel(/Email/).fill("daniel.okafor@halden.example");
  await invite.getByRole("button", { name: "Invite reviewer" }).click();
  const inviteBody = world.writes.find(({ path }) => path.endsWith("/reviewers"))!.body;
  expect(inviteBody).toMatchObject({ lead: false, person: { kind: "new", displayName: "Daniel Okafor" } });
  expect(String((inviteBody.person as Record<string, string>).newMemberId)).toMatch(/^[a-z0-9_-]{1,64}$/);

  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Daniel Okafor" });
  await expect(codeDialog.getByText("ab".repeat(32))).toBeVisible();
  await expect(codeDialog.getByRole("button", { name: "Done" })).toBeDisabled();
  await codeDialog.getByLabel("I copied this link").check();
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
  await expect(extend.getByRole("button", { name: "Extend access" })).toBeDisabled();
  await expect(extend.locator("form").getByRole("status").filter({ hasText: /\S/ })).toBeVisible();
  expect(world.writes.some(({ path }) => path.endsWith("/access"))).toBe(false);
  await extend.getByLabel("Reason").fill("Fieldwork moved by two weeks at the auditor's request.");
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

test("a reviewer with no display name reads Name not set in the team, its menu, the remove dialog and both pickers, never as the ID", async ({ page }) => {
  const world = northwindWorld();
  const unnamed = "rev-7c21a9";
  const unassigned = "rev-5e10b2";
  world.reviewers["eng-1"]!.push({ ...reviewerRecord(unnamed, ""), displayName: null, signedIn: false });
  await mockOperatorWorld(page, world);
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator, signInMethod: "accessCode", nextAfter: null,
      totals: { needsAction: 0, active: 4, deactivated: 0 },
      members: [
        memberRow(operator.memberId, "Ilker Yoru", "ilker@northwind.example", "operator"),
        memberRow(priya.memberId, "Priya Shah", "priya.shah@halden.example"),
        { ...memberRow(unnamed, "", "", "reviewer"), displayName: null, contactEmail: null },
        { ...memberRow(unassigned, "", "", "reviewer"), displayName: null, contactEmail: null },
      ],
    },
  }));
  await page.goto("/?view=engagements&engagement=eng-1&section=team");
  const detail = page.locator("#engagement-detail");
  const row = detail.getByRole("listitem").filter({ hasText: unnamed });
  await expect(row).toContainText("Name not set");
  // The ID tells two nameless reviewers apart as plain text, never as a chip with a copy button.
  await expect(row.getByRole("button", { name: /Copy/ })).toHaveCount(0);
  await detail.getByRole("button", { name: `Actions for Name not set (${unnamed})`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Remove reviewer" }).click();
  const remove = page.getByRole("alertdialog", { name: `Remove Name not set (${unnamed}) from FY2026 SOC 2 Type II?`, exact: true });
  await expect(remove).toBeVisible();
  await remove.getByRole("button", { name: "Cancel" }).click();
  await expect(remove).toHaveCount(0);

  await detail.getByRole("button", { name: "Invite reviewer" }).click();
  const invite = page.getByRole("dialog", { name: "Invite reviewer" });
  await invite.getByRole("combobox", { name: /^Reviewer/ }).click();
  const option = page.getByRole("option").filter({ hasText: unassigned });
  await expect(option).toContainText("Name not set");
  await expect(page.getByRole("option", { name: unassigned, exact: true })).toHaveCount(0);
  await option.click();
  await invite.getByRole("button", { name: "Invite reviewer" }).click();
  await expect(invite).toHaveCount(0);
  await expect(notifications(page).getByText(`Name not set (${unassigned}) is on the audit team.`)).toBeVisible();

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement" }).click();
  const create = page.getByRole("dialog", { name: "Create audit engagement" });
  await create.getByRole("combobox", { name: /Lead reviewer/ }).click();
  const lead = page.getByRole("option").filter({ hasText: unassigned });
  await expect(lead).toContainText("Name not set");
  await expect(page.getByRole("option", { name: unassigned, exact: true })).toHaveCount(0);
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

/** Signs a reviewer in with a one-time code at `start`, counting what the browser reads once the code is accepted. */
async function signInWithCode(page: Page, start: string) {
  await mockReviewerWorld(page, reviewerEngagements(1));
  let signedIn = false;
  const reads = { session: 0, overview: 0 };
  const refused = { status: 401, json: { error: "sign_in_required" } };
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    if (route.request().method() === "POST") {
      signedIn = true;
      return route.fulfill({ status: 204 });
    }
    return signedIn ? route.fulfill({ json: priya }) : route.fulfill(refused);
  });
  await page.route("**/api/overview", (route) => signedIn ? route.fallback() : route.fulfill(refused));
  await routeChecks(page, (route) => signedIn ? route.fallback() : route.fulfill(refused));
  page.on("request", (request) => {
    if (!signedIn || request.method() !== "GET") return;
    const { pathname } = new URL(request.url());
    if (pathname === "/api/session") reads.session += 1;
    if (pathname === "/api/overview") reads.overview += 1;
  });

  await page.goto(start);
  await page.getByLabel("Sign-in link or code").fill("one-time-code-for-priya");
  await page.getByRole("button", { name: "Sign in" }).click();
  return reads;
}

for (const { start, view, lands } of [
  { start: "/", view: "my-work", lands: "the start page" },
  { start: "/?view=engagements", view: "engagements", lands: "the engagements page" },
  { start: "/?view=evidence", view: "evidence", lands: "a link to Evidence" },
] as const) {
  test(`a reviewer who signs in with a code at ${lands} reads the session once, never loads Overview and ends on ${view}`, async ({ page }) => {
    await page.clock.install();
    const reads = await signInWithCode(page, start);

    if (view === "engagements") {
      await expect(page.getByRole("link", { name: "FY2026 SOC 2 Type II", exact: true })).toBeVisible();
      await expect(page.getByText("No checks yet")).toHaveCount(0);
    }
    if (view === "evidence") {
      await expect(page.getByRole("heading", { name: "Evidence", exact: true, level: 1 })).toBeVisible();
    }
    await expect(page).toHaveURL(new RegExp(`${viewPaths[view]}(\\?|$)`));
    await page.clock.fastForward(750);
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    expect(reads).toEqual({ session: 1, overview: 0 });
  });
}

test("activity names the engagement, the reviewer and the recorded reason of an access change and a fieldwork change", async ({ page }) => {
  await mockOperatorWorld(page, northwindWorld());
  const event = {
    memberId: operator.memberId, member: { id: operator.memberId, displayName: "Ilker Yoru", active: true },
    checkId: null, externalFindingId: null, auditEngagementId: "eng-1",
    controlId: null, controlRevision: null, auditEngagementTitle: "FY2026 SOC 2 Type II",
  };
  await page.route("**/api/workspace/activity", (route) => route.fulfill({
    json: {
      access: operator, nextBefore: null,
      events: [
        {
          ...event, id: "44", kind: "audit_engagement_assurance_set", recordedAt: "2026-12-04T11:00:00Z", auditItemId: "9",
          accessChangeReason: "The client added the ledger to the audit scope.",
        },
        {
          ...event, id: "43", kind: "audit_access_extended", recordedAt: "2026-12-04T10:00:00Z", auditItemId: "7",
          accessChangeReason: "Fieldwork moved by two weeks at the auditor's request.", accessEndsOn: "2027-04-30",
        },
        {
          ...event, id: "42", kind: "audit_reviewer_invited", recordedAt: "2026-12-04T09:00:00Z", auditItemId: "mina-kaya",
          reviewer: { id: "mina-kaya", displayName: "Mina Kaya" },
        },
        {
          ...event, id: "41", kind: "audit_reviewer_removed", recordedAt: "2026-12-04T08:00:00Z", auditItemId: "long-name",
          auditEngagementTitle: `FY2026-${"SOC2".repeat(30)}`,
          reviewer: { id: "long-name", displayName: `Reviewer${"Name".repeat(30)}` },
        },
        {
          ...event, id: "40", kind: "audit_reviewer_invited", recordedAt: "2026-12-04T07:00:00Z", auditItemId: "rev-7c21a9",
          reviewer: { id: "rev-7c21a9", displayName: "" },
        },
        {
          ...event, id: "39", kind: "audit_reviewer_removed", recordedAt: "2026-12-04T06:00:00Z", auditItemId: "rev-5e10b2",
          reviewer: null,
        },
      ],
    },
  }));
  await page.goto("/?view=activity");

  const events = page.getByRole("table", { name: "Activity events" });
  const rows = events.getByRole("row").filter({ has: page.getByRole("cell") });
  const extended = rows.filter({ hasText: "Audit team access extended" });
  await expect(extended).toContainText("Audit engagement: FY2026 SOC 2 Type II");
  await expect(extended).toContainText("Access until 30 Apr 2027");
  await expect(extended).toContainText("Reason: Fieldwork moved by two weeks at the auditor's request.");
  const changed = rows.filter({ hasText: "Audit type and scope stated" });
  await expect(changed).toContainText("Audit engagement: FY2026 SOC 2 Type II");
  await expect(changed).toContainText("Reason: The client added the ledger to the audit scope.");
  const invited = rows.filter({ hasText: "Reviewer invited to an audit engagement" });
  await expect(invited.filter({ hasText: "Mina Kaya" })).toContainText("Reviewer");
  await expect(invited.filter({ hasText: "Mina Kaya" })).not.toContainText("mina-kaya");
  await expect(events).not.toContainText("Audit item");
  await expect(events).not.toContainText("eng-1");
  // A reviewer with no display name reads "Name not set" with the ID as plain text, never as a copyable chip;
  // a reviewer the response names no person for reads "Unknown member" and never the ID.
  const unnamed = invited.filter({ hasText: "Name not set" });
  await expect(unnamed).toContainText("rev-7c21a9");
  await expect(unnamed.getByRole("button")).toHaveCount(0);
  const unknown = rows.filter({ hasText: "Reviewer removed from an audit engagement" })
    .filter({ hasText: "Unknown member" });
  await expect(unknown).toHaveCount(1);
  await expect(unknown).not.toContainText("rev-5e10b2");
  await expect(events.getByRole("button", { name: /^Copy/ })).toHaveCount(0);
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

test("a reviewer already on the team is a disabled option that neither a press nor Enter chooses", async ({ page }) => {
  await mockOperatorWorld(page, northwindWorld());
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator, signInMethod: "accessCode", nextAfter: null,
      totals: { needsAction: 0, active: 2, deactivated: 0 },
      members: [
        memberRow(priya.memberId, "Priya Shah", "priya.shah@halden.example"),
        memberRow("paula-shaw", "Paula Shaw", "paula.shaw@halden.example"),
      ],
    },
  }));
  await page.goto("/?view=engagements&engagement=eng-1&section=team");
  await page.locator("#engagement-detail").getByRole("button", { name: "Invite reviewer" }).click();
  const invite = page.getByRole("dialog", { name: "Invite reviewer" });
  const field = invite.getByRole("combobox", { name: /^Reviewer/ });
  await field.click();
  await field.pressSequentially("P");
  const onTeam = page.getByRole("option", { name: /^Priya Shah/ });
  const free = page.getByRole("option", { name: /^Paula Shaw/ });
  await expect(onTeam).toHaveAttribute("aria-disabled", "true");
  await expect(free).not.toHaveAttribute("aria-disabled", "true");

  // A press on the unavailable person keeps the search and the list, and keeps focus in the search box, so typing goes on.
  await onTeam.click({ force: true });
  await expect(field).toHaveValue("P");
  await expect(onTeam).toBeVisible();
  await expect(field).toBeFocused();
  await page.keyboard.type("r");
  await expect(field).toHaveValue("Pr");
  await expect(onTeam).toBeVisible();

  // So does Enter while the unavailable person is the active option.
  const id = await onTeam.getAttribute("id");
  for (let step = 0; step < 3 && await field.getAttribute("aria-activedescendant") !== id; step += 1) await field.press("ArrowDown");
  await expect(field).toHaveAttribute("aria-activedescendant", id ?? "");
  await field.press("Enter");
  await expect(field).toHaveValue("Pr");
  await expect(onTeam).toBeVisible();
  await expect(invite.getByRole("button", { name: /^Reviewer\b/ })).toHaveCount(0);
});

test("with every reviewer already on the team, Existing reviewer is a disabled choice and the drawer opens on New person", async ({ page }) => {
  await mockOperatorWorld(page, northwindWorld());
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator, signInMethod: "accessCode", nextAfter: null,
      totals: { needsAction: 0, active: 1, deactivated: 0 },
      members: [memberRow(priya.memberId, "Priya Shah", "priya.shah@halden.example")],
    },
  }));
  await page.goto("/?view=engagements&engagement=eng-1&section=team");
  await page.locator("#engagement-detail").getByRole("button", { name: "Invite reviewer" }).click();
  const invite = page.getByRole("dialog", { name: "Invite reviewer" });
  const existing = invite.getByRole("radio", { name: /Existing reviewer/ });
  await expect(existing).toBeDisabled();
  await expect(invite).toContainText("Every reviewer in this workspace is already on the audit team.");
  await expect(invite.getByRole("radio", { name: "New person" })).toBeChecked();
  await expect(invite.getByLabel("Name")).toBeVisible();
  // An arrow key cannot land on the disabled choice and leave a dead drawer behind.
  await invite.getByRole("radio", { name: "New person" }).press("ArrowUp");
  await expect(invite.getByRole("radio", { name: "New person" })).toBeChecked();
  await expect(invite.getByRole("combobox", { name: /^Reviewer/ })).toHaveCount(0);
});

test("the create form groups the audit team's access and refuses an access end in the past before submit", async ({ page }) => {
  await mockOperatorWorld(page, northwindWorld());
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  const access = drawer.getByRole("region", { name: "Audit team access" });
  await expect(access.getByLabel("Access starts")).toBeVisible();
  await expect(access.getByRole("combobox", { name: /Lead reviewer/ })).toBeVisible();
  await expect(access.getByRole("group", { name: /Restrict export/ })).toHaveAccessibleDescription(/For the chosen record types/);

  await drawer.getByLabel("Access starts").fill("2020-01-01");
  await drawer.getByLabel("Access ends").fill("2020-01-31");
  await expect(drawer.getByRole("group", { name: "Content" }).getByText("Access cannot end before today (UTC).")).toBeVisible();
  await expect(drawer).toContainText("the audit team's access dates");
});

test("with single sign-on a new reviewer is invited by name alone, and the invitation link can be emailed", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator, signInMethod: "oidc", nextAfter: null,
      totals: { needsAction: 0, active: 1, deactivated: 0 },
      members: [memberRow(priya.memberId, "Priya Shah", "priya.shah@halden.example")],
    },
  }));
  const sent: unknown[] = [];
  await page.route("**/api/invitations/email", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { available: true } });
    sent.push(route.request().postDataJSON());
    return route.fulfill({ status: 204 });
  });
  await page.goto("/?view=engagements&engagement=eng-1&section=team");
  await page.locator("#engagement-detail").getByRole("button", { name: "Invite reviewer" }).click();
  const invite = page.getByRole("dialog", { name: "Invite reviewer" });
  await invite.getByRole("radio", { name: "New person" }).check();
  await invite.getByLabel("Name").fill("Daniel Okafor");
  await invite.getByLabel(/Email/).fill("daniel.okafor@halden.example");
  await invite.getByRole("button", { name: "Invite reviewer" }).click();
  const inviteBody = world.writes.find(({ path }) => path.endsWith("/reviewers"))!.body;
  expect((inviteBody.person as Record<string, unknown>).oidcSubject ?? null).toBeNull();

  const codeDialog = page.getByRole("alertdialog", { name: "Invitation link for Daniel Okafor" });
  await codeDialog.getByRole("button", { name: "Email it to daniel.okafor@halden.example" }).click();
  await expect(codeDialog.getByRole("button", { name: "Done" })).toBeEnabled();
  expect(sent).toEqual([{ code: "ab".repeat(32) }]);
});
