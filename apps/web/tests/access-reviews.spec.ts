import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { overlayExitSeen, watchOverlayExit } from "./support/overlayExit";
import { memberPage } from "./support/personPicker";

type Review = components["schemas"]["AccessReview"];
type Account = components["schemas"]["AccessReviewAccount"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const priya = { id: "priya-shah", displayName: "Priya Shah" };
const dana = { id: "dana-okafor", displayName: "Dana Okafor" };

function account(id: string, name: string, extra: Partial<Account> = {}): Account {
  return {
    id,
    account: name,
    displayName: null,
    role: null,
    isMember: false,
    state: "to_decide",
    decision: null,
    reason: null,
    decidedBy: null,
    decidedAt: null,
    removedOn: null,
    removalReference: null,
    removalRecordedBy: null,
    removalRecordedAt: null,
    own: false,
    ...extra,
  };
}

/** A small API over one workspace's access reviews, holding what the screen wrote. */
async function routeReviews(page: Page) {
  const writes: Array<{ path: string; body: Record<string, unknown> }> = [];
  const reviews = new Map<string, { review: Review; accounts: Account[] }>();
  const detail = (id: string) => {
    const held = reviews.get(id)!;
    const { accounts } = held;
    const decided = accounts.filter((row) => row.decision !== null);
    const review: Review = {
      ...held.review,
      accountCount: accounts.length,
      decidedCount: decided.length,
      revokedCount: decided.filter((row) => row.decision === "revoke").length,
      openRemovalCount: accounts.filter((row) => row.state === "removal_open").length,
    };
    const open = review.status === "in_review";
    return { access: operator, review, accounts, canDecide: open, canSignOff: open };
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/workspace\/members(?:\?|$)/, (route) => route.fulfill({ json: memberPage(operator, [[dana.id, dana.displayName]]) }));
  await page.route(/\/api\/access-reviews(?:\/[^?]*)?(?:\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (request.method() === "GET") {
      const id = path.split("/")[3];
      if (id) return reviews.has(id) ? route.fulfill({ json: detail(id) }) : route.fulfill({ status: 404, json: { error: "not_found" } });
      const status = url.searchParams.get("status") ?? "in_review";
      const listed = [...reviews.keys()].map((key) => detail(key).review).filter((review) => review.status === status);
      return route.fulfill({ json: { access: operator, reviews: listed, nextBefore: null } });
    }
    const body = request.postDataJSON() as Record<string, unknown>;
    writes.push({ path, body });
    if (path === "/api/access-reviews") {
      const pasted = body.accounts as Array<{ account: string; displayName?: string; role?: string }>;
      reviews.set("7", {
        review: {
          id: "7",
          systemName: String(body.systemName),
          source: "pasted_list",
          sourceNote: String(body.sourceNote),
          asOf: "2027-01-04T09:00:00Z",
          dueOn: String(body.dueOn),
          reviewer: dana,
          startedBy: priya,
          status: "in_review",
          signedOffBy: null,
          signedOffAt: null,
          accountCount: 0,
          decidedCount: 0,
          revokedCount: 0,
          openRemovalCount: 0,
          overdue: false,
        },
        accounts: pasted.map((row, index) => account(String(index + 1), row.account, {
          displayName: row.displayName ?? null,
          role: row.role ?? null,
        })),
      });
      return route.fulfill({ status: 201, json: detail("7") });
    }
    const id = path.split("/")[3] ?? "";
    const held = reviews.get(id)!;
    if (path.endsWith("/decisions")) {
      held.accounts = held.accounts.map((row) => row.id !== body.accountId ? row : {
        ...row,
        decision: body.decision as Account["decision"],
        reason: (body.reason as string | undefined) ?? null,
        state: body.decision === "keep" ? "kept" : "removal_open",
        decidedBy: priya,
        decidedAt: "2027-01-05T10:00:00Z",
      });
    } else if (path.endsWith("/removals")) {
      held.accounts = held.accounts.map((row) => row.id !== body.accountId ? row : {
        ...row,
        state: "removed",
        removedOn: String(body.removedOn),
        removalReference: String(body.reference),
        removalRecordedBy: priya,
        removalRecordedAt: "2027-01-06T10:00:00Z",
      });
    } else if (path.endsWith("/sign-off")) {
      held.review = { ...held.review, status: "completed", signedOffBy: priya, signedOffAt: "2027-01-07T10:00:00Z" };
    }
    return route.fulfill({ json: detail(id) });
  });
  return writes;
}

test("starts a review from a pasted list, decides each account, records the removal and signs it off", async ({ page }) => {
  const writes = await routeReviews(page);
  await page.goto("/audits/access-reviews");
  await expect(page.getByRole("heading", { name: "No open access reviews" })).toBeVisible();

  await page.getByRole("button", { name: "Start review" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Start access review" });
  await drawer.getByLabel("System", { exact: true }).fill("Production AWS");
  await drawer.getByRole("radio", { name: "A list exported from the system" }).check();
  await drawer.getByLabel("Accounts list").fill("ops-admin, Ops Admin, AdministratorAccess\nci-deploy\n\nlee@northwind.example, Lee Park, ReadOnly");
  await drawer.getByLabel("Where the list came from").fill("IAM credential report, 4 Jan 2027");
  await drawer.getByRole("combobox", { name: /^Reviewer\b/ }).click();
  await page.getByRole("option", { name: /^Dana Okafor/ }).click();
  await drawer.getByLabel("Due date (UTC)").fill("2027-01-31");
  await drawer.getByRole("button", { name: "Start review" }).click();
  await expect(drawer).toHaveCount(0);

  expect(writes[0]).toEqual({
    path: "/api/access-reviews",
    body: {
      workspaceId: "northwind",
      memberId: "priya-shah",
      requestId: expect.any(String),
      systemName: "Production AWS",
      source: "pasted_list",
      sourceNote: "IAM credential report, 4 Jan 2027",
      accounts: [
        { account: "ops-admin", displayName: "Ops Admin", role: "AdministratorAccess" },
        { account: "ci-deploy" },
        { account: "lee@northwind.example", displayName: "Lee Park", role: "ReadOnly" },
      ],
      reviewerMemberId: "dana-okafor",
      dueOn: "2027-01-31",
    },
  });
  await expect(page.getByRole("heading", { level: 1, name: "Production AWS" })).toBeVisible();
  const accounts = page.getByRole("table", { name: "Accounts" });
  await expect(accounts.getByRole("link")).toHaveCount(3);
  await expect(page.getByRole("button", { name: "Sign off" })).toBeDisabled();

  // A revoke needs a reason.
  await accounts.getByRole("link", { name: "ops-admin" }).click();
  const decide = page.getByRole("dialog", { name: "Decide access" });
  await decide.getByRole("radio", { name: "Revoke access" }).check();
  await decide.getByRole("button", { name: "Save decision" }).click();
  await expect(decide).toContainText("Say why the access is revoked.");
  await decide.getByLabel("Reason").fill("Admin access no longer needed after the migration");
  await decide.getByRole("button", { name: "Save decision" }).click();
  await expect(decide).toHaveCount(0);

  for (const name of ["ci-deploy", "lee@northwind.example"]) {
    await accounts.getByRole("link", { name }).click();
    await decide.getByRole("radio", { name: "Keep access" }).check();
    await decide.getByRole("button", { name: "Save decision" }).click();
    await expect(decide).toHaveCount(0);
  }
  await expect(page.getByRole("heading", { name: "Every account is decided" })).toBeVisible();

  // The revoked account waits for its removal before the review can be signed off.
  await expect(page.getByRole("button", { name: "Sign off" })).toBeDisabled();
  await page.getByRole("link", { name: "Revoked 1" }).click();
  await page.getByRole("table", { name: "Accounts" }).getByRole("link", { name: "ops-admin" }).click();
  const removal = page.getByRole("dialog", { name: "Record removal" });
  await removal.getByLabel("Removed on (UTC)").fill("2027-01-06");
  await removal.getByLabel("Ticket or change").fill("CHG-4410");
  await removal.getByRole("button", { name: "Record removal" }).click();
  await expect(removal).toHaveCount(0);

  await page.getByRole("button", { name: "Sign off" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Sign off this review?" });
  await confirm.getByRole("button", { name: "Sign off" }).click();
  await expect(confirm).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Sign off" })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Accounts" }).getByRole("link")).toHaveCount(0);

  expect(writes.slice(1).map(({ path, body }) => ({ path, body: { ...body, workspaceId: undefined, memberId: undefined } }))).toEqual([
    { path: "/api/access-reviews/7/decisions", body: { accountId: "1", decision: "revoke", reason: "Admin access no longer needed after the migration" } },
    { path: "/api/access-reviews/7/decisions", body: { accountId: "2", decision: "keep" } },
    { path: "/api/access-reviews/7/decisions", body: { accountId: "3", decision: "keep" } },
    { path: "/api/access-reviews/7/removals", body: { accountId: "1", removedOn: "2027-01-06", reference: "CHG-4410" } },
    { path: "/api/access-reviews/7/sign-off", body: {} },
  ]);
});

test("a repeated account in a pasted list is refused before anything is sent", async ({ page }) => {
  const writes = await routeReviews(page);
  await page.goto("/audits/access-reviews");
  await page.getByRole("button", { name: "Start review" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Start access review" });
  await drawer.getByLabel("System", { exact: true }).fill("GitHub");
  await drawer.getByRole("radio", { name: "A list exported from the system" }).check();
  await drawer.getByLabel("Accounts list").fill("octocat\nOctoCat");
  await drawer.getByLabel("Where the list came from").fill("Organization members export");
  await drawer.getByRole("button", { name: "Start review" }).click();
  await expect(drawer).toContainText("OctoCat is listed more than once.");
  expect(writes).toEqual([]);
});

test("a pasted row with a part longer than the server keeps is named by its row and the limit before anything is sent", async ({ page }) => {
  const writes = await routeReviews(page);
  await page.goto("/audits/access-reviews");
  await page.getByRole("button", { name: "Start review" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Start access review" });
  await drawer.getByLabel("System", { exact: true }).fill("GitHub");
  await drawer.getByRole("radio", { name: "A list exported from the system" }).check();
  await drawer.getByLabel("Accounts list").fill(`octocat, Octo Cat, admin\n\nhubot, Hubot, ${"r".repeat(161)}`);
  await drawer.getByLabel("Where the list came from").fill("Organization members export");
  await drawer.getByRole("button", { name: "Start review" }).click();
  await expect(drawer).toContainText("Row 3: the role is longer than 160 characters.");
  expect(writes).toEqual([]);
});

test("the start drawer and an account's decision dialog close with the shared exit instead of vanishing", async ({ page }) => {
  await routeReviews(page);
  await page.goto("/audits/access-reviews");
  await page.getByRole("button", { name: "Start review" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Start access review" });
  await expect(drawer).toBeVisible();
  await watchOverlayExit(drawer);
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toHaveCount(0);
  expect(await overlayExitSeen(page)).toBe(true);

  await page.getByRole("button", { name: "Start review" }).first().click();
  await drawer.getByLabel("System", { exact: true }).fill("Production AWS");
  await drawer.getByRole("radio", { name: "A list exported from the system" }).check();
  await drawer.getByLabel("Accounts list").fill("ops-admin");
  await drawer.getByLabel("Where the list came from").fill("IAM credential report, 4 Jan 2027");
  await drawer.getByRole("combobox", { name: /^Reviewer\b/ }).click();
  await page.getByRole("option", { name: /^Dana Okafor/ }).click();
  await drawer.getByLabel("Due date (UTC)").fill("2027-01-31");
  await drawer.getByRole("button", { name: "Start review" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Production AWS" })).toBeVisible();

  await page.getByRole("table", { name: "Accounts" }).getByRole("link", { name: "ops-admin" }).click();
  const decide = page.getByRole("dialog", { name: "Decide access" });
  await expect(decide).toBeVisible();
  await watchOverlayExit(decide);
  await decide.getByRole("button", { name: "Cancel" }).click();
  await expect(decide).toHaveCount(0);
  expect(await overlayExitSeen(page)).toBe(true);
});

test("the register pages by number: a failed page retries in place, a reload keeps the page, and Previous goes back", async ({ page }) => {
  const review = (id: string, systemName: string): Review => ({
    id,
    systemName,
    source: "pasted_list",
    sourceNote: "Exported from the admin console",
    asOf: "2027-01-04T09:00:00Z",
    dueOn: "2027-02-01",
    reviewer: dana,
    startedBy: priya,
    status: "in_review",
    signedOffBy: null,
    signedOffAt: null,
    accountCount: 2,
    decidedCount: 0,
    revokedCount: 0,
    openRemovalCount: 0,
    overdue: false,
  });
  const pages: Record<string, { reviews: Review[]; nextBefore: string | null }> = {
    "": { reviews: [review("9", "Payroll"), review("8", "Source control")], nextBefore: "8" },
    "8": { reviews: [review("5", "Cloud console"), review("4", "Ticketing")], nextBefore: "4" },
    "4": { reviews: [review("2", "Mail")], nextBefore: null },
  };
  let failSecondPage = true;
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/access-reviews(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before") ?? "";
    if (before === "8" && failSecondPage) {
      failSecondPage = false;
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    const held = pages[before]!;
    return route.fulfill({ json: { access: operator, ...held } });
  });

  await page.goto("/audits/access-reviews");
  const table = page.getByRole("table", { name: "Access reviews" });
  const pager = page.getByRole("navigation", { name: "Access review pages" });
  await expect(table.getByRole("link", { name: "Payroll", exact: true })).toBeVisible();
  await expect(pager.getByRole("button", { name: /previous/i })).toBeDisabled();

  await pager.getByRole("button", { name: /next/i }).click();
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(table.getByRole("link", { name: "Payroll", exact: true })).toBeVisible();
  await retry.click();
  await expect(table.getByRole("link", { name: "Cloud console", exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: "Payroll", exact: true })).toHaveCount(0);
  await expect(retry).toHaveCount(0);
  await expect(page).toHaveURL(/[?&]page=2(?:&|$)/);

  await page.reload();
  await expect(table.getByRole("link", { name: "Cloud console", exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: "Payroll", exact: true })).toHaveCount(0);

  await pager.getByRole("button", { name: /next/i }).click();
  await expect(table.getByRole("link", { name: "Mail", exact: true })).toBeVisible();
  await expect(pager.getByRole("button", { name: /next/i })).toBeDisabled();
  await expect(page).toHaveURL(/[?&]page=3(?:&|$)/);

  await pager.getByRole("button", { name: /previous/i }).click();
  await pager.getByRole("button", { name: /previous/i }).click();
  await expect(table.getByRole("link", { name: "Payroll", exact: true })).toBeVisible();
  await expect(page).not.toHaveURL(/[?&]page=/);
});

test("a page the register no longer holds moves back to the last page there is", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/access-reviews(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      reviews: [{
        id: "3", systemName: "Payroll", source: "pasted_list", sourceNote: "Export", asOf: "2027-01-04T09:00:00Z",
        dueOn: "2027-02-01", reviewer: dana, startedBy: priya, status: "in_review", signedOffBy: null, signedOffAt: null,
        accountCount: 1, decidedCount: 0, revokedCount: 0, openRemovalCount: 0, overdue: false,
      } satisfies Review],
      nextBefore: null,
    },
  }));

  await page.goto("/audits/access-reviews?page=4");
  await expect(page.getByRole("table", { name: "Access reviews" }).getByRole("link", { name: "Payroll", exact: true })).toBeVisible();
  await expect(page).not.toHaveURL(/[?&]page=/);
});
