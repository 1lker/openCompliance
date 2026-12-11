import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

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

test("All policies shows state and in-force revision once per row", async ({ page }) => {
  await fixture(page, [overduePolicy, draftPolicy, inReviewPolicy, inForcePolicy]);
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

  // Folded overdue Next review date text from the removed 640 px clipping test.
  const headers = (await table.getByRole("columnheader").allInnerTexts()).map((text) => text.trim());
  const nextReviewColumn = headers.indexOf("Next review");
  expect(nextReviewColumn).toBeGreaterThanOrEqual(0);
  const overdueRow = table.getByRole("row").filter({ hasText: overduePolicy.title });
  const cell = overdueRow.getByRole("cell").nth(nextReviewColumn);
  await expect(cell).toContainText("Overdue · due 28 Nov 2026");
  await expect(cell.locator('time[datetime="2026-11-28"]')).toBeVisible();
});

// Folded both < 640 px stacked policy row checks (state/revision deduplication, aria-describedby, trigger click, body tap) into one untagged chromium-1440 test.
test("stacked All policies rows name each state and in-force revision once and open the record", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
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

  // Folded aria-describedby metadata description assertions on stacked rows.
  const inReviewTrigger = inReviewRow.getByRole("button", { name: inReviewPolicy.title, exact: true });
  await expect(inReviewTrigger).toHaveAttribute("aria-describedby", /.+/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/In review/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/Revision 2/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/Next review/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/Priya Shah/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/Revision 1 in force/);

  const trigger = draftRow.getByRole("button", { name: draftPolicy.title, exact: true });
  await expect(trigger).toBeVisible();
  await trigger.click();
  await expect(page.getByRole("navigation", { name: "Policy navigation" })).toContainText(draftPolicy.title);
  await expect(page.getByRole("heading", { name: draftPolicy.title })).toBeVisible();

  // Folded body tap open on stacked row.
  await page.goto("/?view=policies");
  const bodyTapDraftRow = policiesTable(page).getByRole("row").filter({ hasText: draftPolicy.title });
  await bodyTapDraftRow.getByText(/Draft/i).click();
  await expect(page.getByRole("heading", { name: draftPolicy.title })).toBeVisible();
});

test("policy row triggers disable while older policies are loading", async ({ page }) => {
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

test("searching policies queries the server across pages and bulk owner reassignment updates active policies", async ({ page }) => {
  const offPagePolicy: Policy = {
    ...inForcePolicy,
    id: "12",
    title: "Disaster recovery policy",
    ownerMemberId: "priya-shah",
    owner: priya,
  };
  let listedPolicies: Policy[] = [draftPolicy, inForcePolicy];
  const listQueries: Array<string | null> = [];
  const bulkWrites: unknown[] = [];

  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(actor, [["priya-shah", "Priya Shah"], [actor.memberId, "Marcus Lee"]]) }));
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], notAdopted: [], nextAfter: null } }));
  await page.route("**/api/program/policies/templates", (route) =>
    route.fulfill({ json: { access: actor, licenceNote: "Licence.", sourceNote: "Sources.", templates: [] } }));
  await page.route("**/api/starter-controls", (route) =>
    route.fulfill({
      json: { access: actor, version: 2, name: "Starter controls", note: "Starter note.", packs: [], entries: [], mappingUpdates: [] },
    }));
  await page.route("**/api/program/policies/reassign-owner", (route) => {
    const body = route.request().postDataJSON();
    bulkWrites.push(body);
    listedPolicies = listedPolicies.map((policy) =>
      policy.id === draftPolicy.id ? { ...policy, ownerMemberId: actor.memberId, owner: marcus } : policy);
    return route.fulfill({
      status: 200,
      json: {
        access: actor,
        updated: [{ id: draftPolicy.id, ownerMemberId: actor.memberId }],
        skipped: [{ id: inForcePolicy.id, reason: "unchanged" }],
      },
    });
  });
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const q = new URL(route.request().url()).searchParams.get("q");
    listQueries.push(q);
    const items = q
      ? [...listedPolicies, offPagePolicy].filter((policy) => policy.title.toLowerCase().includes(q.toLowerCase()))
      : listedPolicies;
    return route.fulfill({ json: { access: actor, policies: items, nextBefore: q ? null : "49" } });
  });

  await page.goto("/?view=policies");
  const table = policiesTable(page);
  await expect(table).toContainText(draftPolicy.title);
  await expect(table).not.toContainText(offPagePolicy.title);

  // Server-side search reaches policies beyond page 1.
  const search = page.getByRole("searchbox", { name: "Search policies", exact: true });
  await search.fill("disaster");
  await expect(table).toContainText(offPagePolicy.title);
  expect(listQueries).toContain("disaster");

  await search.fill("");
  await expect(table).toContainText(draftPolicy.title);

  // Bulk owner reassignment submits selected policy IDs and reports updated + skipped counts.
  await table.getByRole("checkbox", { name: draftPolicy.title }).check();
  await table.getByRole("checkbox", { name: inForcePolicy.title }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected policies" });
  await expect(toolbar).toContainText("2 selected");
  await toolbar.getByRole("button", { name: "Reassign owner", exact: true }).click();

  const dialog = page.getByRole("dialog", { name: "Reassign policy owner" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Marcus Lee/ }).click();
  await dialog.getByRole("button", { name: "Reassign 2 policies", exact: true }).click();

  await expect(dialog).toHaveCount(0);
  await expect(notifications(page).getByText("1 policy reassigned.")).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: inForcePolicy.title })).toContainText("1 policy left unchanged");
  expect(bulkWrites).toEqual([{
    workspaceId: actor.workspaceId,
    memberId: actor.memberId,
    policyIds: [draftPolicy.id, inForcePolicy.id],
    ownerMemberId: actor.memberId,
  }]);
});

test("a member without policy management rights sees no bulk selection or owner reassignment controls", async ({ page }) => {
  const approver: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "elena-rossi",
    role: "operator",
    capabilities: [{ capability: "approval", reach: "workspace" }],
  };
  await page.route("**/api/session", (route) => route.fulfill({ json: approver }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: approver, policies: [draftPolicy, inForcePolicy], nextBefore: null } }));

  await page.goto("/?view=policies");
  const table = policiesTable(page);
  await expect(table).toContainText(inForcePolicy.title);
  await expect(table.getByRole("checkbox")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reassign owner" })).toHaveCount(0);
});
