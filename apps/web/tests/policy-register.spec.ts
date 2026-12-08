import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";

type Policy = components["schemas"]["PolicySummary"];
type Revision = components["schemas"]["PolicyRevision"];

const actor = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");
const marcus = person(actor.memberId, "Marcus Lee");

const inForcePolicy: Policy = {
  id: "49",
  title: "Change management policy",
  currentRevision: 1,
  currentState: "in_force",
  latestPublishedRevision: 1,
  lastPublishedAt: "2026-11-02T09:12:21Z",
  createdAt: "2026-11-02T08:31:12Z",
  createdByMemberId: "priya-shah",
  createdBy: priya,
  ownerMemberId: "priya-shah",
  owner: priya,
  reviewIntervalMonths: 12,
  inForceRevision: 1,
  effectiveFrom: "2026-11-02",
  nextReviewOn: null,
  reviewDue: false,
  retiredAt: null,
};

const inReviewPolicy: Policy = {
  ...inForcePolicy,
  id: "50",
  title: "Deployment access policy",
  currentRevision: 2,
  currentState: "in_review",
  inForceRevision: 1,
  nextReviewOn: "2027-11-02",
};

const draftPolicy: Policy = {
  ...inForcePolicy,
  id: "51",
  title: "Incident response policy",
  currentRevision: 1,
  currentState: "draft",
  latestPublishedRevision: null,
  lastPublishedAt: null,
  inForceRevision: null,
  effectiveFrom: null,
  nextReviewOn: null,
};

const overduePolicy: Policy = {
  ...inForcePolicy,
  id: "52",
  title: "Acceptable use policy",
  nextReviewOn: "2026-11-28",
  reviewDue: true,
};

const draftRevision: Revision = {
  policyId: draftPolicy.id,
  revision: 1,
  title: draftPolicy.title,
  state: "draft",
  change: null,
  content: "Every security incident is reported and triaged.",
  createdAt: draftPolicy.createdAt,
  createdByMemberId: actor.memberId,
  createdBy: marcus,
  submission: null,
  review: null,
  publication: null,
};

async function fixture(page: Page, policies: Policy[] = [draftPolicy, inReviewPolicy, inForcePolicy]) {
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, policies, nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], notAdopted: [], nextAfter: null } }));
  await page.route("**/api/program/policies/templates", (route) =>
    route.fulfill({ json: { access: actor, licenceNote: "Licence.", sourceNote: "Sources.", templates: [] } }));
  await page.route("**/api/starter-controls", (route) =>
    route.fulfill({
      json: {
        access: actor,
        version: 2,
        name: "Starter controls",
        note: "Starter note.",
        packs: [],
        entries: [],
        mappingUpdates: [],
      },
    }));
  await page.route(`**/api/program/policies/${draftPolicy.id}`, (route) =>
    route.fulfill({
      json: {
        access: actor,
        policy: draftPolicy,
        currentRevision: draftRevision,
        lastPublishedRevision: null,
        inForceRevision: null,
      },
    }));
  await page.route(`**/api/program/policies/${draftPolicy.id}/controls`, (route) =>
    route.fulfill({ json: { access: actor, links: [], nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/51\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.goto("/?view=policies");
}

function policiesTable(page: Page) {
  return page.getByRole("table", { name: "Policies", exact: true });
}

/** How far past its cell or any clipping ancestor inside the table's scroll container the element reaches. */
async function hiddenWidth(element: Locator) {
  return element.evaluate((node) => {
    const box = node.getBoundingClientRect();
    const scroller = node.closest<HTMLElement>('[role="group"]');
    let clip = scroller ? scroller.getBoundingClientRect().right : Infinity;
    for (let parent = node.parentElement; parent && parent !== scroller; parent = parent.parentElement) {
      if (getComputedStyle(parent).overflowX !== "visible") clip = Math.min(clip, parent.getBoundingClientRect().right);
      if (parent.matches('td, [role="cell"]')) {
        clip = Math.min(clip, parent.getBoundingClientRect().right - parseFloat(getComputedStyle(parent).paddingRight));
      }
    }
    return Math.max(0, box.right - clip);
  });
}

test("All policies shows state and in-force revision once per row", async ({ page }) => {
  await fixture(page);
  const table = policiesTable(page);

  const inForceRow = table.getByRole("row").filter({ hasText: inForcePolicy.title });
  await expect(inForceRow.getByText(/In force/i)).toHaveCount(1);
  await expect(inForceRow.getByText(/Revision 1/i)).toHaveCount(1);

  const inReviewRow = table.getByRole("row").filter({ hasText: inReviewPolicy.title });
  await expect(inReviewRow.getByText(/In review/i)).toHaveCount(1);
  await expect(inReviewRow.getByText(/Revision 2/i)).toHaveCount(1);
  await expect(inReviewRow.getByText(/Revision 1/i)).toHaveCount(1);

  const draftRow = table.getByRole("row").filter({ hasText: draftPolicy.title });
  await expect(draftRow.getByText(/Draft/i)).toHaveCount(1);
  await expect(draftRow.getByText(/Nothing in force/i)).toHaveCount(1);
  await expect(draftRow).not.toContainText(/in force\s+in force/i);
});

test("stacked All policies rows name each state and in-force revision once and open the record", { tag: "@matrix" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 1440) >= 640, "Stacked policy rows render below 640 px.");
  await fixture(page);
  const table = policiesTable(page);

  const draftRow = table.getByRole("row").filter({ hasText: draftPolicy.title });
  await expect(draftRow.getByText(/Draft/i)).toHaveCount(1);
  await expect(draftRow).not.toContainText(/in force/i);

  const inForceRow = table.getByRole("row").filter({ hasText: inForcePolicy.title });
  await expect(inForceRow.getByText(/In force/i)).toHaveCount(1);
  await expect(inForceRow.getByText(/Revision 1/i)).toHaveCount(1);

  const inReviewRow = table.getByRole("row").filter({ hasText: inReviewPolicy.title });
  await expect(inReviewRow.getByText(/In review/i)).toHaveCount(1);
  await expect(inReviewRow.getByText(/Revision 2/i)).toHaveCount(1);
  await expect(inReviewRow.getByText(/Revision 1/i)).toHaveCount(1);

  const trigger = draftRow.getByRole("button", { name: draftPolicy.title, exact: true });
  await expect(trigger).toBeVisible();
  await trigger.click();
  await expect(page.getByRole("navigation", { name: "Policy navigation" })).toContainText(draftPolicy.title);
  await expect(page.getByRole("heading", { name: draftPolicy.title })).toBeVisible();
});

test("All policies fits an overdue Next review date at 640 px without clipping or sideways scroll", { tag: "@matrix" }, async ({ page }) => {
  await page.setViewportSize({ width: 640, height: 800 });
  await fixture(page, [overduePolicy, draftPolicy, inReviewPolicy, inForcePolicy]);
  const table = policiesTable(page);
  await expect(table).toBeVisible();

  const headers = (await table.getByRole("columnheader").allInnerTexts()).map((text) => text.trim());
  const nextReviewColumn = headers.indexOf("Next review");
  expect(nextReviewColumn).toBeGreaterThanOrEqual(0);

  const overdueRow = table.getByRole("row").filter({ hasText: overduePolicy.title });
  const cell = overdueRow.getByRole("cell").nth(nextReviewColumn);
  await expect(cell).toContainText("Overdue · due 28 Nov 2026");

  const tableOverflow = await table.evaluate((element) => {
    const scroller = element.closest<HTMLElement>('[role="group"]');
    return scroller ? scroller.scrollWidth - scroller.clientWidth : null;
  });
  expect(tableOverflow).not.toBeNull();
  expect(tableOverflow!).toBeLessThanOrEqual(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(640);

  const time = cell.locator('time[datetime="2026-11-28"]');
  await expect(time).toBeVisible();
  expect(await hiddenWidth(time)).toBeLessThanOrEqual(1);
  expect(await cell.evaluate((node) => node.scrollWidth - node.clientWidth)).toBeLessThanOrEqual(1);
});

test("policy row triggers disable while older policies are loading", { tag: "@matrix" }, async ({ page }) => {
  let releaseOlder!: () => void;
  const olderHeld = new Promise<void>((resolve) => { releaseOlder = resolve; });
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === draftPolicy.id) {
      await olderHeld;
      return route.fulfill({ json: { access: actor, policies: [inForcePolicy], nextBefore: null } });
    }
    return route.fulfill({ json: { access: actor, policies: [draftPolicy], nextBefore: draftPolicy.id } });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], notAdopted: [], nextAfter: null } }));
  await page.route("**/api/program/policies/templates", (route) =>
    route.fulfill({ json: { access: actor, licenceNote: "Licence.", sourceNote: "Sources.", templates: [] } }));
  await page.route("**/api/starter-controls", (route) =>
    route.fulfill({
      json: {
        access: actor,
        version: 2,
        name: "Starter controls",
        note: "Starter note.",
        packs: [],
        entries: [],
        mappingUpdates: [],
      },
    }));

  await page.goto("/?view=policies");
  const table = policiesTable(page);
  const trigger = table.getByRole("button", { name: draftPolicy.title, exact: true });
  await expect(trigger).toBeEnabled();

  try {
    await page.getByRole("button", { name: "Load older policies", exact: true }).click();
    await expect(trigger).toBeDisabled();
  } finally {
    releaseOlder();
  }

  await expect(trigger).toBeEnabled();
  await expect(table.getByRole("button", { name: inForcePolicy.title, exact: true })).toBeVisible();
});

test("stacked All policies rows describe their status, review date and metadata via aria-describedby and open on body tap", { tag: "@matrix" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 1440) >= 640, "Stacked policy rows render below 640 px.");
  await fixture(page, [draftPolicy, inReviewPolicy]);
  const table = policiesTable(page);

  const inReviewRow = table.getByRole("row").filter({ hasText: inReviewPolicy.title });
  const trigger = inReviewRow.getByRole("button", { name: inReviewPolicy.title, exact: true });
  await expect(trigger).toHaveAttribute("aria-describedby", /.+/);
  await expect(trigger).toHaveAccessibleDescription(/In review/);
  await expect(trigger).toHaveAccessibleDescription(/Revision 2/);
  await expect(trigger).toHaveAccessibleDescription(/Next review/);
  await expect(trigger).toHaveAccessibleDescription(/Priya Shah/);
  await expect(trigger).toHaveAccessibleDescription(/Revision 1 in force/);

  const draftRow = table.getByRole("row").filter({ hasText: draftPolicy.title });
  await draftRow.getByText(/Draft/i).click();
  await expect(page.getByRole("heading", { name: draftPolicy.title })).toBeVisible();
});
