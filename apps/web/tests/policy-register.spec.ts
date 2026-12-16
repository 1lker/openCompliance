import { readFileSync } from "node:fs";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { POLICY_OWNER_FILTER_MAX } from "../src/shared/limits";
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

test("downloading the policies in force saves one PDF", { tag: "@webkit" }, async ({ page }) => {
  await page.route("**/api/program/policies/in-force/pdf", (route) => route.fulfill({
    status: 200,
    headers: { "content-type": "application/pdf", "content-disposition": 'attachment; filename="policies-in-force-2026-12-16.pdf"' },
    body: Buffer.from("%PDF-1.7\n%synthetic\n"),
  }));
  await fixture(page);
  await expect(policyList(page).getByRole("link", { name: inForcePolicy.title, exact: true })).toBeVisible();
  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  const saved = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: "Download in-force PDF", exact: true }).click();
  const file = await saved;
  expect(file.suggestedFilename()).toBe("policies-in-force-2026-12-16.pdf");
  expect(readFileSync(await file.path()).subarray(0, 5).toString()).toBe("%PDF-");
});

test("an import that skips files toasts what it imported and leaves a notice naming each skipped file with why", async ({ page }) => {
  const imported: Revision = { ...draftRevision, policyId: "60", title: "Clean desk policy", content: "Desks are cleared." };
  const requests: { fileName: string; requestId: string }[] = [];
  await page.route("**/api/program/policies/import", (route) => {
    const { fileName, requestId } = route.request().postDataJSON() as { fileName: string; requestId: string };
    requests.push({ fileName, requestId });
    if (fileName === "clean-desk.md") return route.fulfill({ status: 201, json: { access: actor, revision: imported } });
    // The server answers a Markdown file that is not UTF-8 as it answers a file of another type.
    return fileName === "latin1.md"
      ? route.fulfill({ status: 415, json: { error: "document_type_not_allowed" } })
      : route.fulfill({ status: 422, json: { error: "archive_invalid" } });
  });
  await fixture(page);
  await expect(policyList(page).getByRole("link", { name: inForcePolicy.title, exact: true })).toBeVisible();

  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Import policies…", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Import policies", exact: true });
  await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();
  await dialog.locator("input[type=file]").setInputFiles([
    { name: "clean-desk.md", mimeType: "text/markdown", buffer: Buffer.from("# Clean desk policy\n\nDesks are cleared.\n") },
    { name: "handbook.docx", mimeType: "application/octet-stream", buffer: Buffer.from("not a word file") },
    { name: "latin1.md", mimeType: "text/markdown", buffer: Buffer.from([0x23, 0x20, 0xe9, 0x0a]) },
  ]);
  await expect(dialog.getByRole("list", { name: "Chosen files", exact: true }).getByRole("listitem"))
    .toHaveText(["clean-desk.md", "handbook.docx", "latin1.md"]);
  // Each chosen file is named once, in the list.
  await expect(dialog.getByText("clean-desk.md")).toHaveCount(1);
  await dialog.getByRole("button", { name: "Import 3 files", exact: true }).click();

  await expect(notifications(page).getByText("Imported 1 policy", { exact: true })).toBeVisible();
  expect(requests.map((request) => request.fileName)).toEqual(["clean-desk.md", "handbook.docx", "latin1.md"]);
  expect(new Set(requests.map((request) => request.requestId)).size).toBe(3);
  const notice = page.getByRole("status").filter({ hasText: "handbook.docx" });
  await expect(notice).toContainText("latin1.md");
  await expect(notice).not.toContainText("clean-desk.md");
  await notice.getByRole("button", { name: /^Dismiss/ }).click();
  await expect(page.getByRole("status").filter({ hasText: "handbook.docx" })).toHaveCount(0);
});

/** The library's rows: one paged table, or one table for each group of the library. */
function policyList(page: Page) {
  return page.getByRole("main");
}

test("All policies shows state and in-force revision once per row", async ({ page }) => {
  await fixture(page, [overduePolicy, draftPolicy, inReviewPolicy, inForcePolicy]);
  const table = policyList(page);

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

  // An overdue review reads on the row's muted line with its date.
  const overdueRow = table.getByRole("row").filter({ hasText: overduePolicy.title });
  await expect(overdueRow).toContainText("Overdue · due 28 Nov 2026");
  await expect(overdueRow.locator('time[datetime="2026-11-28"]')).toBeVisible();
});

test("wide All policies rows keep the owner and in-force revision inside the policy cell so the title has the room", async ({ page }) => {
  await fixture(page);
  const table = policyList(page);
  const headers = (await table.getByRole("columnheader").allInnerTexts()).map((text) => text.trim());
  expect(headers).not.toContain("Owner");
  expect(headers).not.toContain("In force");

  const inReviewRow = table.getByRole("row").filter({ hasText: inReviewPolicy.title });
  const trigger = inReviewRow.getByRole("link", { name: inReviewPolicy.title, exact: true });
  await expect(trigger).toHaveAccessibleDescription(/Priya Shah/);
  await expect(trigger).toHaveAccessibleDescription(/Revision 1 in force/);
});

// Folded both < 640 px stacked policy row checks (state/revision deduplication, aria-describedby, trigger click, body tap) into one untagged chromium-1440 test.
test("stacked All policies rows name each state and in-force revision once and open the record", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await fixture(page);
  const table = policyList(page);

  const draftRow = table.getByRole("row").filter({ hasText: draftPolicy.title });
  await expect(draftRow.getByText(/Draft/i)).toHaveCount(1);
  await expect(draftRow.getByText(/Nothing in force/i)).toHaveCount(1);

  const inForceRow = table.getByRole("row").filter({ hasText: inForcePolicy.title });
  await expect(inForceRow.getByText(/In force/i)).toHaveCount(1);
  await expect(inForceRow.getByText(/Revision 1/i)).toHaveCount(1);

  const inReviewRow = table.getByRole("row").filter({ hasText: inReviewPolicy.title });
  await expect(inReviewRow.getByText(/In review/i)).toHaveCount(1);
  await expect(inReviewRow.getByText(/Revision 2/i)).toHaveCount(1);
  await expect(inReviewRow.getByText(/Revision 1/i)).toHaveCount(1);

  // Folded aria-describedby metadata description assertions on stacked rows.
  const inReviewTrigger = inReviewRow.getByRole("link", { name: inReviewPolicy.title, exact: true });
  await expect(inReviewTrigger).toHaveAttribute("aria-describedby", /.+/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/In review/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/Revision 2/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/Next review/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/Priya Shah/);
  await expect(inReviewTrigger).toHaveAccessibleDescription(/Revision 1 in force/);

  const trigger = draftRow.getByRole("link", { name: draftPolicy.title, exact: true });
  await expect(trigger).toBeVisible();
  await trigger.click();
  await expect(page.getByRole("navigation", { name: "Policy navigation" })).toContainText("Policies");
  await expect(page.getByRole("heading", { name: draftPolicy.title })).toBeVisible();
});

test("policy row triggers disable while the next page of policies is loading", async ({ page }) => {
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
  const table = policyList(page);
  const trigger = table.getByRole("link", { name: draftPolicy.title, exact: true });
  await expect(trigger).not.toHaveAttribute("aria-disabled", "true");

  try {
    await page.getByRole("navigation", { name: "Policy pages" }).getByRole("button", { name: /next/i }).click();
    await expect(trigger).toHaveAttribute("aria-disabled", "true");
  } finally {
    releaseOlder();
  }

  // Once the next page is in, its row triggers are enabled again, and so are the first page's on the way back.
  const nextTrigger = table.getByRole("link", { name: inForcePolicy.title, exact: true });
  await expect(nextTrigger).toBeVisible();
  await expect(nextTrigger).not.toHaveAttribute("aria-disabled", "true");
  await expect(trigger).toHaveCount(0);
  await page.getByRole("navigation", { name: "Policy pages" }).getByRole("button", { name: /previous/i }).click();
  await expect(trigger).toBeVisible();
  await expect(trigger).not.toHaveAttribute("aria-disabled", "true");
});

test("a policy filter chosen on a later page starts the list again on page 1, and a reload keeps the filter and the page", async ({ page }) => {
  await fixture(page);
  const encryptionPolicy: Policy = { ...inForcePolicy, id: "60", title: "Encryption policy" };
  const reads: Array<{ state: string | null; before: string | null }> = [];
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const state = params.get("state");
    const before = params.get("before");
    reads.push({ state, before });
    const [newest, oldest] = state === "in_force" ? [encryptionPolicy, inForcePolicy] : [draftPolicy, inReviewPolicy];
    return route.fulfill({ json: before
      ? { access: actor, policies: [oldest], nextBefore: null }
      : { access: actor, policies: [newest], nextBefore: newest.id } });
  });

  await page.goto("/policies?page=2");
  const table = policyList(page);
  const pages = page.getByRole("navigation", { name: "Policy pages" });
  await expect(table.getByRole("link", { name: inReviewPolicy.title, exact: true })).toBeVisible();

  const stateTrigger = page.getByRole("combobox", { name: "State" });
  await stateTrigger.click();
  await page.getByRole("option", { name: "In force" }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/[?&]state=in_force(?:&|$)/);
  await expect(page).not.toHaveURL(/[?&]page=/);
  await expect(table.getByRole("link", { name: encryptionPolicy.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: inReviewPolicy.title, exact: true })).toHaveCount(0);

  await pages.getByRole("button", { name: /next/i }).click();
  await expect(table.getByRole("link", { name: inForcePolicy.title, exact: true })).toBeVisible();
  await expect(page).toHaveURL(/[?&]page=2(?:&|$)/);
  await expect(page).toHaveURL(/[?&]state=in_force(?:&|$)/);

  reads.length = 0;
  await page.reload();
  await expect(table.getByRole("link", { name: inForcePolicy.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: encryptionPolicy.title, exact: true })).toHaveCount(0);
  await expect(stateTrigger).toContainText("In force");
  expect(reads.filter(({ state }) => state !== null)).toEqual([
    { state: "in_force", before: null },
    { state: "in_force", before: encryptionPolicy.id },
  ]);
});

test("an owner the link names that the workspace does not list is not shown as a member ID", async ({ page }) => {
  await fixture(page);
  const unlisted = "zz-anything";
  const requested: string[] = [];
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    requested.push(new URL(route.request().url()).searchParams.get("owner") ?? "");
    return route.fulfill({ json: { access: actor, policies: [inForcePolicy], nextBefore: null, owners: [priya] } });
  });

  await page.goto(`/policies?owner=${unlisted}`);
  await expect(policyList(page).getByRole("link", { name: inForcePolicy.title, exact: true })).toBeVisible();
  const ownerTrigger = page.getByRole("combobox", { name: "Owner" });
  await expect(ownerTrigger).toBeVisible();
  await expect(ownerTrigger).not.toContainText(unlisted);
  expect(requested).toContain(unlisted);
});

test("a link that names more owners than the server takes keeps the first ones", async ({ page }) => {
  await fixture(page);
  const owners = Array.from({ length: POLICY_OWNER_FILTER_MAX + 2 }, (_, index) => `member-${String(index + 1).padStart(2, "0")}`);
  const requested: string[][] = [];
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    requested.push((new URL(route.request().url()).searchParams.get("owner") ?? "").split(",").filter(Boolean));
    return route.fulfill({ json: { access: actor, policies: [inForcePolicy], nextBefore: null, owners: [priya] } });
  });

  await page.goto(`/policies?${owners.map((owner) => `owner=${owner}`).join("&")}`);
  await expect(policyList(page).getByRole("link", { name: inForcePolicy.title, exact: true })).toBeVisible();
  // The list also reads without a filter, for the workspace's owners; every read that names owners names the first ones.
  const narrowed = requested.filter((read) => read.length > 0);
  expect(narrowed.length).toBeGreaterThan(0);
  for (const read of narrowed) expect(read).toEqual(owners.slice(0, POLICY_OWNER_FILTER_MAX));
});

test("a policy search survives opening a policy, going Back and a reload", async ({ page }) => {
  await fixture(page);
  const searches: string[] = [];
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const q = new URL(route.request().url()).searchParams.get("q") ?? "";
    searches.push(q);
    const policies = q ? [draftPolicy] : [draftPolicy, inReviewPolicy, inForcePolicy];
    return route.fulfill({ json: { access: actor, policies, nextBefore: null } });
  });
  const table = policyList(page);
  await expect(table).toContainText(inForcePolicy.title);

  await page.getByRole("searchbox", { name: "Search policies" }).fill("incident");
  await expect(page).toHaveURL(/[?&]q=incident(?:&|$)/);
  await expect(table.getByRole("link", { name: inForcePolicy.title, exact: true })).toHaveCount(0);
  await table.getByRole("link", { name: draftPolicy.title, exact: true }).click();
  await page.getByRole("dialog", { name: draftPolicy.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page.getByRole("heading", { name: draftPolicy.title })).toBeVisible();

  const beforeBack = searches.length;
  await page.goBack();
  await expect(page.getByRole("searchbox", { name: "Search policies" })).toHaveValue("incident");
  await expect(table.getByRole("link", { name: draftPolicy.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: inForcePolicy.title, exact: true })).toHaveCount(0);
  await expect.poll(() => searches.slice(beforeBack)).toContain("incident");

  await page.reload();
  await expect(page.getByRole("searchbox", { name: "Search policies" })).toHaveValue("incident");
  await expect(table.getByRole("link", { name: draftPolicy.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: inForcePolicy.title, exact: true })).toHaveCount(0);
  await expect(page).toHaveURL(/[?&]q=incident(?:&|$)/);

  // The record page's own way back shows the same list as the browser's Back does.
  const way = page.getByRole("navigation", { name: "Policy navigation" }).getByRole("link", { name: "Policies", exact: true });
  await table.getByRole("link", { name: draftPolicy.title, exact: true }).click();
  await page.getByRole("dialog", { name: draftPolicy.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(way).toHaveAttribute("href", "/policies?q=incident");
  await way.click();
  await expect(page).toHaveURL(/[?&]q=incident(?:&|$)/);
  await expect(page.getByRole("searchbox", { name: "Search policies" })).toHaveValue("incident");
  await expect(table.getByRole("link", { name: draftPolicy.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: inForcePolicy.title, exact: true })).toHaveCount(0);

  // A policy that is gone says so and offers the same way back.
  await page.route(`**/api/program/policies/${draftPolicy.id}`, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await table.getByRole("link", { name: draftPolicy.title, exact: true }).click();
  await page.getByRole("dialog", { name: draftPolicy.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page.getByRole("heading", { level: 2, name: "Policy not found", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to policies", exact: true })).toHaveAttribute("href", "/policies?q=incident");
});

test("a member who may approve but not manage policies selects policies to approve, offered only for a policy in review, never to reassign owners", async ({ page }) => {
  const approver: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "elena-rossi",
    role: "operator",
    capabilities: [{ capability: "approval", reach: "workspace" }],
  };
  await page.route("**/api/session", (route) => route.fulfill({ json: approver }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: approver, policies: [draftPolicy, inReviewPolicy, inForcePolicy], nextBefore: null } }));

  await page.goto("/?view=policies");
  const table = policyList(page);
  await expect(table).toContainText(inForcePolicy.title);
  await table.getByRole("checkbox", { name: draftPolicy.title }).check();
  const bulk = page.getByRole("region", { name: "Bulk policy actions", exact: true });
  await expect(bulk).toContainText("1 selected");
  await expect(bulk.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await table.getByRole("checkbox", { name: inReviewPolicy.title }).check();
  await expect(bulk.getByRole("button", { name: "Approve", exact: true })).toBeVisible();
  await expect(bulk.getByRole("button", { name: "Put in force", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reassign owner" })).toHaveCount(0);
});

test("bulk approve asks the record's own-revision confirmation and approves each revision as the record does", async ({ page }) => {
  const mine: Policy = { ...draftPolicy, id: "61", title: "Clean desk policy", currentState: "in_review", createdByMemberId: actor.memberId, createdBy: marcus };
  const theirs: Policy = { ...draftPolicy, id: "60", title: "Remote work policy", currentState: "in_review" };
  const inReview = (policy: Policy, author: typeof priya): Revision => ({
    ...draftRevision, policyId: policy.id, title: policy.title, state: "in_review", createdByMemberId: author.id, createdBy: author,
    submission: { submittedAt: "2026-12-10T09:00:00Z", submittedByMemberId: author.id, submittedBy: author },
  });
  const revisions = new Map([[mine.id, inReview(mine, marcus)], [theirs.id, inReview(theirs, priya)]]);
  for (const policy of [mine, theirs]) {
    await page.route(`**/api/program/policies/${policy.id}`, (route) => route.fulfill({
      json: { access: actor, policy, currentRevision: revisions.get(policy.id), lastPublishedRevision: null, inForceRevision: null },
    }));
  }
  const reviews: { policyId: string; body: Record<string, unknown> }[] = [];
  await page.route(/\/api\/program\/policies\/(60|61)\/revisions\/1\/review$/, (route) => {
    const policyId = new URL(route.request().url()).pathname.split("/")[4]!;
    reviews.push({ policyId, body: route.request().postDataJSON() });
    return route.fulfill({ status: 201, json: { access: actor, revision: revisions.get(policyId) } });
  });
  await fixture(page, [mine, theirs, inForcePolicy]);

  const table = policyList(page);
  await table.getByRole("checkbox", { name: mine.title }).check();
  await table.getByRole("checkbox", { name: theirs.title }).check();
  await table.getByRole("checkbox", { name: inForcePolicy.title }).check();
  await page.getByRole("region", { name: "Bulk policy actions", exact: true }).getByRole("button", { name: "Approve", exact: true }).click();

  const dialog = page.getByRole("dialog", { name: "Approve 2 policies?", exact: true });
  await expect(dialog.getByText("You wrote 1 of them. It is recorded as a single-operator approval.", { exact: true })).toBeVisible();
  await dialog.getByRole("textbox", { name: "Reason" }).fill("Quarterly policy review.");
  await dialog.getByRole("button", { name: "Approve 2 policies", exact: true }).click();

  await expect(notifications(page).getByText("Approved 2 policies", { exact: true })).toBeVisible();
  // The approval takes effect on the browser's own date, so today is read in the browser's zone.
  const today = await page.evaluate(() => {
    const now = new Date();
    return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`;
  });
  const sent = (policyId: string) => reviews.find((review) => review.policyId === policyId)?.body;
  expect(reviews).toHaveLength(2);
  expect(sent(mine.id)).toMatchObject({ decision: "approved", reason: "Quarterly policy review.", effectiveFrom: today, nextReviewOn: null, singleOperator: true });
  expect(sent(theirs.id)).toMatchObject({ decision: "approved", reason: "Quarterly policy review.", effectiveFrom: today, nextReviewOn: null, singleOperator: false });
  const notice = page.getByRole("status").filter({ hasText: inForcePolicy.title });
  await expect(notice).toBeVisible();
  await expect(notice).not.toContainText(theirs.title);
});

test("register filters show selected labels and keep workspace-wide owner options across empty search", async ({ page }) => {
  const dana = person("dana-okafor", "Dana Okafor");
  const requestedUrls: string[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    requestedUrls.push(url.search);
    const q = url.searchParams.get("q") ?? "";
    const state = url.searchParams.get("state") ?? "";
    const owner = url.searchParams.get("owner") ?? "";
    const review = url.searchParams.get("review") ?? "";
    const all = [overduePolicy, draftPolicy, inReviewPolicy, inForcePolicy];
    const filtered = q
      ? []
      : all.filter((item) => {
        if (state && !state.split(",").includes(item.currentState)) return false;
        if (owner && !owner.split(",").includes(item.ownerMemberId)) return false;
        if (review === "overdue" && !item.reviewDue) return false;
        return true;
      });
    // Server returns workspace-wide owners including Dana Okafor even when Dana's policies are on page 2 or filtered out.
    return route.fulfill({
      json: {
        access: actor,
        policies: filtered,
        nextBefore: null,
        owners: [priya, dana],
      },
    });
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

  // Direct empty-search URL still offers the Owner filter with workspace-wide owners.
  await page.goto("/policies?q=nonexistent");
  await expect(page.getByRole("heading", { name: "No policies match" })).toBeVisible();
  const ownerTrigger = page.getByRole("combobox", { name: "Owner" });
  await expect(ownerTrigger).toBeVisible();
  await ownerTrigger.click();
  await expect(page.getByRole("option", { name: "Dana Okafor" })).toBeVisible();
  await page.getByRole("option", { name: "Dana Okafor" }).click();
  await page.keyboard.press("Escape");
  await expect(ownerTrigger).toContainText("Dana Okafor");
  await expect(ownerTrigger).not.toContainText("1 selected");

  // Clear filters and select State = In force and Next review = Overdue: pills show readable labels.
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  const stateTrigger = page.getByRole("combobox", { name: "State" });
  await stateTrigger.click();
  await page.getByRole("option", { name: "In force" }).click();
  await page.keyboard.press("Escape");
  await expect(stateTrigger).toContainText("In force");
  await expect(stateTrigger).not.toContainText("1 selected");

  const reviewTrigger = page.getByRole("combobox", { name: "Next review" });
  await reviewTrigger.click();
  await page.getByRole("option", { name: "Overdue" }).click();
  await page.keyboard.press("Escape");
  await expect(reviewTrigger).toContainText("Overdue");
  await expect(reviewTrigger).not.toContainText("1 selected");
  expect(requestedUrls.some((qs) => qs.includes("state=in_force") && qs.includes("review=overdue"))).toBe(true);
});

const approvedPolicy: Policy = {
  ...draftPolicy,
  id: "53",
  title: "Data retention policy",
  currentState: "approved",
};

const changesRequestedPolicy: Policy = {
  ...draftPolicy,
  id: "54",
  title: "Supplier security policy",
  currentState: "changes_requested",
};

const retiredPolicy: Policy = {
  ...inForcePolicy,
  id: "48",
  title: "Legacy VPN policy",
  currentState: "retired",
  retiredAt: "2026-12-01T09:00:00Z",
};

/** One policy in every group of the library, newest first as the list sends them. */
const library = [changesRequestedPolicy, approvedPolicy, overduePolicy, draftPolicy, inReviewPolicy, inForcePolicy, retiredPolicy];

function group(page: Page, label: string): Locator {
  return page.getByRole("button", { name: new RegExp(`^${label} \\d+$`) });
}

function groupTable(page: Page, label: string): Locator {
  return page.getByRole("table", { name: label, exact: true });
}

test("the library groups policies by state, the groups that wait on someone first and open, retired ones folded", { tag: "@narrow" }, async ({ page }) => {
  await fixture(page, library);

  const labels = ["Needs a decision", "Review overdue", "Drafts", "In force", "Retired"];
  const toggles = page.getByRole("main").getByRole("button", { name: new RegExp(`^(${labels.join("|")}) \\d+$`) });
  await expect(toggles).toHaveText([
    /^Needs a decision\s*2$/,
    /^Review overdue\s*1$/,
    /^Drafts\s*2$/,
    /^In force\s*1$/,
    /^Retired\s*1$/,
  ]);
  for (const label of labels.slice(0, 4)) await expect(group(page, label)).toHaveAttribute("aria-expanded", "true");
  await expect(group(page, "Retired")).toHaveAttribute("aria-expanded", "false");

  // A revision in review, or approved and not yet in force, waits on a decision; each row keeps its own state.
  const decisions = groupTable(page, "Needs a decision");
  await expect(decisions.getByRole("link", { name: inReviewPolicy.title, exact: true })).toBeVisible();
  await expect(decisions.getByRole("row").filter({ hasText: approvedPolicy.title })).toContainText("Approved");
  await expect(groupTable(page, "Review overdue").getByRole("link", { name: overduePolicy.title, exact: true })).toBeVisible();
  await expect(groupTable(page, "Drafts").getByRole("link", { name: changesRequestedPolicy.title, exact: true })).toBeVisible();
  await expect(groupTable(page, "In force").getByRole("link", { name: inForcePolicy.title, exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: retiredPolicy.title, exact: true })).toBeHidden();
  await group(page, "Retired").click();
  await expect(groupTable(page, "Retired").getByRole("link", { name: retiredPolicy.title, exact: true })).toBeVisible();
});

test("the groups hold every page of the library, with one count and no pages", async ({ page }) => {
  const inForce = Array.from({ length: 30 }, (_, index): Policy => ({ ...inForcePolicy, id: String(200 - index), title: `Policy in force ${index + 1}` }));
  const lateDraft: Policy = { ...draftPolicy, id: "120", title: "Late draft policy" };
  await fixture(page, [inForcePolicy]);
  const reads: (string | null)[] = [];
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before);
    return route.fulfill({ json: before === null
      ? { access: actor, policies: inForce, nextBefore: inForce.at(-1)!.id }
      : { access: actor, policies: [lateDraft], nextBefore: null } });
  });
  await page.goto("/policies");

  await expect(groupTable(page, "Drafts").getByRole("link", { name: lateDraft.title, exact: true })).toBeVisible();
  await expect(group(page, "In force")).toHaveText(/^In force\s*30$/);
  await expect(page.getByText("31 policies", { exact: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Policy pages" })).toHaveCount(0);
  expect(reads).toContain(inForce.at(-1)!.id);

  // A long group shows its first rows; Show all adds the rest and moves focus to the first added row.
  const inForceRows = groupTable(page, "In force");
  await expect(inForceRows.getByRole("link")).toHaveCount(6);
  await page.getByRole("button", { name: "Show all 30", exact: true }).click();
  await expect(inForceRows.getByRole("link")).toHaveCount(30);
  await expect(inForceRows.getByRole("link", { name: inForce[6]!.title, exact: true })).toBeFocused();
});

test("one select-all selects the rows the open groups show, and a selection across groups goes to one bulk action", async ({ page }) => {
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: memberPage(actor, [[priya.id, priya.displayName], [marcus.id, marcus.displayName]]),
  }));
  const writes: { policyIds: string[]; ownerMemberId: string }[] = [];
  await page.route("**/api/program/policies/reassign-owner", (route) => {
    const body = route.request().postDataJSON() as { policyIds: string[]; ownerMemberId: string };
    writes.push(body);
    return route.fulfill({ status: 201, json: { access: actor, updated: body.policyIds.map((id) => ({ id })), skipped: [] } });
  });
  await fixture(page, library);
  await expect(group(page, "Needs a decision")).toBeVisible();

  const selectAll = page.getByRole("checkbox", { name: "Select all rows" });
  await expect(selectAll).toHaveCount(1);
  await selectAll.check();
  const bulk = page.getByRole("region", { name: "Bulk policy actions", exact: true });
  // Every row of the open groups: Needs a decision 2, Review overdue 1, Drafts 2 and In force 1.
  await expect(bulk).toContainText("6 selected");
  await group(page, "Retired").click();
  await expect(groupTable(page, "Retired").getByRole("checkbox", { name: retiredPolicy.title })).not.toBeChecked();
  await expect(selectAll).toBeChecked({ indeterminate: true });
  await bulk.getByRole("button", { name: "Unselect all", exact: true }).click();
  await expect(bulk).toHaveCount(0);

  await groupTable(page, "Needs a decision").getByRole("checkbox", { name: inReviewPolicy.title }).check();
  await groupTable(page, "In force").getByRole("checkbox", { name: inForcePolicy.title }).check();
  await expect(bulk).toContainText("2 selected");
  await bulk.getByRole("button", { name: "Reassign owner", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign policy owner" });
  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Marcus Lee/ }).click();
  await dialog.getByRole("button", { name: "Reassign 2 policies", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toEqual([expect.objectContaining({ policyIds: [inReviewPolicy.id, inForcePolicy.id], ownerMemberId: marcus.id })]);
});

test("a state filter keeps one paged list, and a search opens every group", async ({ page }) => {
  await fixture(page, library);

  await page.goto("/policies?state=in_force");
  await expect(page.getByRole("table", { name: "Policies", exact: true }).getByRole("link", { name: inForcePolicy.title, exact: true })).toBeVisible();
  await expect(group(page, "In force")).toHaveCount(0);

  await page.goto("/policies?q=policy");
  await expect(group(page, "Retired")).toHaveAttribute("aria-expanded", "true");
  await expect(groupTable(page, "Retired").getByRole("link", { name: retiredPolicy.title, exact: true })).toBeVisible();
});

test("coming back from a policy's record shows and focuses its row, past its group's first rows", async ({ page }) => {
  const drafts = Array.from({ length: 6 }, (_, index): Policy => ({ ...draftPolicy, id: String(70 - index), title: `Draft policy ${index + 1}` }));
  await fixture(page, [...drafts, draftPolicy, inForcePolicy]);
  const drafted = groupTable(page, "Drafts");
  await page.getByRole("button", { name: "Show all 7", exact: true }).click();
  await drafted.getByRole("link", { name: draftPolicy.title, exact: true }).click();
  await page.getByRole("dialog", { name: draftPolicy.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page.getByRole("heading", { name: draftPolicy.title, level: 1 })).toBeVisible();

  await page.getByRole("navigation", { name: "Policy navigation" }).getByRole("link", { name: "Policies", exact: true }).click();
  await expect(drafted.getByRole("link", { name: draftPolicy.title, exact: true })).toBeFocused();
});

test("a bulk decision counts as not confirmed only the policies the server did not answer for", async ({ page }) => {
  const gateway: Policy = { ...draftPolicy, id: "63", title: "Remote work policy", currentState: "approved" };
  const offline: Policy = { ...draftPolicy, id: "62", title: "Clean desk policy", currentState: "approved" };
  const refused: Policy = { ...draftPolicy, id: "58", title: "Mobile device policy", currentState: "approved" };
  const decided: string[] = [];
  await page.route(/\/api\/program\/policies\/(58|62|63)\/revisions\/1\/publish$/, (route) => {
    const policyId = new URL(route.request().url()).pathname.split("/")[4]!;
    decided.push(policyId);
    if (policyId === refused.id) return route.fulfill({ status: 409, json: { error: "policy_revision_changed" } });
    return policyId === gateway.id
      ? route.fulfill({ status: 504, json: { error: "gateway_timeout" } })
      : route.abort("failed");
  });
  await fixture(page, [gateway, offline, refused, inForcePolicy]);

  const list = policyList(page);
  for (const policy of [gateway, offline, refused]) await list.getByRole("checkbox", { name: policy.title }).check();
  await page.getByRole("region", { name: "Bulk policy actions", exact: true }).getByRole("button", { name: "Put in force", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Put 3 policies in force?", exact: true })
    .getByRole("button", { name: "Put 3 policies in force", exact: true }).click();

  const notice = page.getByRole("status").filter({ hasText: gateway.title });
  await expect(notice).toContainText(offline.title);
  await expect(notice).toContainText(refused.title);
  // The two the server did not answer for may have been put in force; the one it refused was not.
  await expect(notice).toContainText(/2 policies were not confirmed as put in force/i);
  expect(decided.sort()).toEqual([refused.id, offline.id, gateway.id]);
});

test("the in-force PDF is not offered while no policy is in force on any page, and a retired policy does not count", async ({ page }) => {
  await fixture(page, [draftPolicy]);
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({ json: before === null
      ? { access: actor, policies: [draftPolicy], nextBefore: draftPolicy.id }
      : { access: actor, policies: [retiredPolicy], nextBefore: null } });
  });
  await page.goto("/policies");

  await expect(group(page, "Retired")).toBeVisible();
  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  const item = page.getByRole("menuitem", { name: /^Download in-force PDF/ });
  await expect(item).toBeDisabled();
  // The turned-off item says why it is off.
  await expect(item).not.toHaveAccessibleName("Download in-force PDF");
});

test("a policy retired since the library was read turns the in-force PDF off, with no message", async ({ page }) => {
  let policies = [inForcePolicy];
  await page.route("**/api/program/policies/in-force/pdf", (route) => {
    policies = [retiredPolicy];
    return route.fulfill({ status: 409, json: { error: "policy_revision_not_in_force" } });
  });
  await fixture(page, policies);
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, policies, nextBefore: null } }));
  await page.goto("/policies");

  const menu = page.getByRole("button", { name: "More policy actions", exact: true });
  const item = page.getByRole("menuitem", { name: /^Download in-force PDF/ });
  await expect(policyList(page).getByRole("link", { name: inForcePolicy.title, exact: true })).toBeVisible();
  await menu.click();
  await expect(item).toBeEnabled();
  await item.click();

  await expect(policyList(page).getByRole("link", { name: retiredPolicy.title, exact: true })).toBeVisible();
  await menu.click();
  await expect(item).toBeDisabled();
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
});

test("the record peek steps through the rows in the order the groups show them, across group boundaries", async ({ page }) => {
  await fixture(page, library);

  // The list sends the policies newest first; the groups put the ones that wait on someone first, so the two orders differ.
  const shown: string[] = [];
  for (const label of ["Needs a decision", "Review overdue", "Drafts", "In force"]) {
    const links = groupTable(page, label).getByRole("link");
    await expect(links.first()).toBeVisible();
    shown.push(...(await links.allTextContents()));
  }
  expect(shown).toHaveLength(6);
  expect(shown).not.toEqual(library.filter((policy) => policy.retiredAt === null).map((policy) => policy.title));

  const peek = page.getByRole("dialog");
  const previous = peek.getByRole("button", { name: "Previous", exact: true });
  const next = peek.getByRole("button", { name: "Next", exact: true });
  await groupTable(page, "Needs a decision").getByRole("link", { name: shown[0]!, exact: true }).click();
  await expect(peek).toHaveAccessibleName(shown[0]!);
  await expect(previous).toBeDisabled();
  for (const title of shown.slice(1)) {
    await next.click();
    await expect(peek).toHaveAccessibleName(title);
  }
  await expect(next).toBeDisabled();
  for (const title of shown.slice(0, -1).reverse()) {
    await previous.click();
    await expect(peek).toHaveAccessibleName(title);
  }
  await expect(previous).toBeDisabled();
});
