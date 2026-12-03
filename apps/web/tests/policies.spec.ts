import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Revision = components["schemas"]["PolicyRevision"];
type Policy = components["schemas"]["PolicySummary"];
const actor = { workspaceId: "policy-fixture", memberId: "policy-operator", role: "operator" } satisfies WorkspaceAccess;
const literal = `  Γραμμή 1 · 安全\n\t<policy-example> & custodian\n${"u".repeat(320)}`;
const first: Revision = {
  policyId: "49", revision: 1, title: "Deployment access policy", content: literal,
  createdAt: "2026-12-02T08:31:12Z", createdByMemberId: actor.memberId, review: null, publication: null,
};
const reason = "The retention requirements match the deployment scope.";
const approved: Revision = { ...first, review: {
  decision: "approved", reason, reviewedAt: "2026-12-02T08:32:21Z", reviewedByMemberId: actor.memberId,
} };
const published: Revision = { ...approved, publication: {
  publishedAt: "2026-12-02T08:39:22.123456Z", publishedByMemberId: actor.memberId,
} };
const second: Revision = { ...first, revision: 2, title: "Deployment custody policy", content: "Return the deployment key to its custodian.",
  createdAt: "2026-12-02T12:34:50Z" };
const third: Revision = { ...second, revision: 3, title: "Deployment custody and receipt policy", content: "Record the custodian’s signed receipt.\n  Retain the original."
};
const unrelated: Revision = { ...first, policyId: "47", title: "Production rollback policy", content: "Agree on the rollback owner." };
const listPath = /\/api\/program\/policies(?:\?|$)/;
const detailPath = "**/api/program/policies/49";
const revisePath = /\/api\/program\/policies\/49\/revisions(?:\?|$)/;
const reviewPath = "**/api/program/policies/49/revisions/1/review";
const publishPath = "**/api/program/policies/49/revisions/1/publish";

function summary(current: Revision, latest: Revision | null = null): Policy {
  return {
    id: current.policyId, title: current.title, currentRevision: current.revision,
    currentState: current.publication ? "published" : current.review?.decision ?? "draft",
    latestPublishedRevision: latest?.revision ?? null, lastPublishedAt: latest?.publication?.publishedAt ?? null,
    createdAt: first.createdAt, createdByMemberId: first.createdByMemberId,
  };
}

function detail(current: Revision, latest: Revision | null = null) {
  return { access: actor, policy: summary(current, latest), currentRevision: current, lastPublishedRevision: latest };
}

async function session(page: Page, getAccess: () => WorkspaceAccess | undefined = () => actor) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function choose(page: Page, revision: Revision) {
  const button = page.getByRole("list", { name: "Policy library" }).getByRole("button", { name: revision.title, exact: true });
  await expect(button).toBeEnabled();
  await button.press("Enter");
}

function current(page: Page) {
  return page.getByRole("region", { name: "Current policy revision", exact: true });
}

async function enterReview(panel: Locator, decision: "Approve revision" | "Request changes") {
  await panel.getByRole("button", { name: "Review revision", exact: true }).press("Enter");
  const form = panel.getByRole("region", { name: "Review policy revision", exact: true });
  await expect(form.getByRole("heading", { name: "Review policy revision" })).toBeFocused();
  await form.getByRole("button", { name: decision, exact: true }).press("Enter");
  const field = form.getByLabel("Review reason");
  await expect(field).toBeFocused();
  await field.fill(`  ${reason}  `);
  return form;
}

test("creates literal text, records an exact approval and deliberately publishes the same revision", async ({ page }) => {
  await session(page);
  let saved: Revision | undefined;
  let publishedVersion: Revision | null = null;
  let listReads = 0;
  const drafts: components["schemas"]["CreatePolicy"][] = [];
  const reviews: components["schemas"]["ReviewPolicy"][] = [];
  const publications: components["schemas"]["PublishPolicy"][] = [];
  await page.route(listPath, (route) => {
    if (route.request().method() === "GET") return ++listReads === 1
      ? route.fulfill({ status: 503, json: { error: "access_unavailable" } })
      : route.fulfill({ json: { access: actor, policies: [], nextBefore: null } });
    drafts.push(route.request().postDataJSON());
    saved = first;
    return route.fulfill({ status: 201, json: { access: actor, revision: saved } });
  });
  await page.route(detailPath, (route) => route.fulfill({ json: detail(saved!, publishedVersion) }));
  await page.route(reviewPath, (route) => {
    reviews.push(route.request().postDataJSON());
    saved = approved;
    return route.fulfill({ status: 201, json: { access: actor, revision: saved } });
  });
  await page.route(publishPath, (route) => {
    publications.push(route.request().postDataJSON());
    publishedVersion = saved = published;
    return route.fulfill({ status: 201, json: { access: actor, revision: saved } });
  });

  await page.goto("/?view=policies");
  await expect(page.getByRole("alert")).toContainText("Could not load policies.");
  await page.getByRole("button", { name: "Retry loading policies", exact: true }).press("Enter");
  await expect(page.getByRole("heading", { name: "No policies yet" })).toBeVisible();
  const start = page.getByRole("button", { name: "New policy", exact: true });
  await expect(start).toBeEnabled();
  await start.press("Enter");
  const draft = page.getByRole("region", { name: "New policy draft" });
  await expect(draft.getByRole("heading", { name: "New policy draft" })).toBeFocused();
  await draft.getByLabel("Policy title").fill(`  ${first.title}  `);
  await draft.getByLabel("Policy text").fill(literal.replaceAll("\n", "\r\n"));
  await draft.getByRole("button", { name: "Save draft", exact: true }).press("Enter");
  const panel = current(page);
  await expect(page.getByRole("heading", { name: first.title, exact: true })).toBeFocused();
  const content = panel.locator("p").filter({ hasText: "<policy-example>" });
  expect(await content.textContent()).toBe(literal);
  await expect(page.locator("policy-example")).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Publish revision", exact: true })).toHaveCount(0);
  const review = await enterReview(panel, "Approve revision");
  await expect(review).toContainText("Revision 1 · Draft");
  expect(reviews).toEqual([]);
  await review.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  await expect(panel).toContainText("Revision 1 · Approved");
  await panel.getByRole("button", { name: "Publish revision", exact: true }).press("Enter");
  const confirmation = panel.getByRole("region", { name: "Confirm policy publication" });
  await expect(confirmation.getByRole("heading", { name: "Confirm policy publication" })).toBeFocused();
  await expect(confirmation).toContainText("Revision 1 · Approved");
  expect(publications).toEqual([]);
  await confirmation.getByRole("button", { name: "Confirm publication", exact: true }).press("Enter");
  await expect(panel).toContainText("Revision 1 · Published");
  await expect(page.getByRole("region", { name: "Latest published revision" })).toContainText("08:39:22.123456 UTC");
  expect(drafts).toEqual([{ workspaceId: actor.workspaceId, memberId: actor.memberId, requestId: drafts[0]?.requestId,
    title: first.title, content: literal }]);
  expect(reviews).toEqual([{ workspaceId: actor.workspaceId, memberId: actor.memberId, requestId: reviews[0]?.requestId, decision: "approved", reason }]);
  expect(publications).toEqual([{ workspaceId: actor.workspaceId, memberId: actor.memberId, requestId: publications[0]?.requestId }]);
  const scan = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("keeps the last publication beside a later draft, records changes, and reads paged history", async ({ page }) => {
  await session(page);
  const needsChanges: Revision = { ...second, review: {
    decision: "changes_requested", reason, reviewedAt: "2026-12-02T12:45:11Z", reviewedByMemberId: actor.memberId,
  } };
  let head = second;
  const historyCursors: (string | null)[] = [];
  await page.route(listPath, (route) => route.fulfill({ json: { access: actor, policies: [summary(head, published)], nextBefore: null } }));
  await page.route(detailPath, (route) => route.fulfill({ json: detail(head, published) }));
  await page.route("**/api/program/policies/49/revisions/2/review", (route) => {
    expect(route.request().postDataJSON()).toMatchObject({ decision: "changes_requested", reason });
    head = needsChanges;
    return route.fulfill({ status: 201, json: { access: actor, revision: head } });
  });
  await page.route(revisePath, (route) => {
    if (route.request().method() === "POST") {
      expect(route.request().postDataJSON()).toMatchObject({ expectedRevision: 2, title: third.title, content: third.content });
      head = third;
      return route.fulfill({ status: 201, json: { access: actor, revision: head } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    historyCursors.push(before);
    return route.fulfill({ json: { access: actor, revisions: before ? [published] : [third, needsChanges], nextBefore: before ? null : "2" } });
  });
  await page.goto("/?view=policies");
  await choose(page, second);
  const panel = current(page);
  const latest = page.getByRole("region", { name: "Latest published revision", exact: true });
  await expect(latest).toContainText("Revision 1 · Published");
  await expect(latest).toContainText("<policy-example>");
  const review = await enterReview(panel, "Request changes");
  await review.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  await expect(panel).toContainText("Revision 2 · Changes requested");
  await expect(panel.getByRole("button", { name: "Publish revision", exact: true })).toHaveCount(0);
  await panel.getByRole("button", { name: "New draft revision", exact: true }).press("Enter");
  const edit = panel.getByRole("region", { name: "New draft revision", exact: true });
  await expect(edit.getByLabel("Policy title")).toHaveValue(second.title);
  await edit.getByLabel("Policy title").fill(third.title);
  await edit.getByLabel("Policy text").fill(third.content);
  await edit.getByRole("button", { name: "Save draft", exact: true }).press("Enter");
  await expect(panel).toContainText("Revision 3 · Draft");
  await expect(latest).toContainText("Revision 1 · Published");
  expect(historyCursors).toEqual([]);
  await page.getByRole("button", { name: "View policy history" }).press("Enter");
  const history = page.getByRole("region", { name: "Policy revision history", exact: true });
  await expect(history.getByRole("heading", { name: "Policy revision history" })).toBeFocused();
  await history.getByRole("button", { name: "Load older policy revisions", exact: true }).click();
  await history.getByRole("button", { name: "View revision 1", exact: true }).press("Enter");
  const old = history.getByRole("region", { name: "Policy revision 1", exact: true });
  await expect(old.getByRole("heading", { name: "Policy revision 1", exact: true })).toBeFocused();
  await expect(old).toContainText("<policy-example>");
  await expect(old.getByRole("button", { name: /^Review|Publish/ })).toHaveCount(0);
  expect(historyCursors).toEqual([null, "2"]);
});

test("validates a replayed historical draft and only retries the read after a saved receipt", async ({ page }) => {
  await session(page);
  await page.route(listPath, (route) => route.fulfill({ json: { access: actor, policies: [summary(first)], nextBefore: null } }));
  let reads = 0;
  await page.route(detailPath, (route) => {
    if (++reads === 2) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    return route.fulfill({ json: detail(reads === 1 ? first : third) });
  });
  const writes: components["schemas"]["RevisePolicy"][] = [];
  await page.route(revisePath, (route) => {
    writes.push(route.request().postDataJSON());
    return writes.length === 1 ? route.fulfill({ status: 503, json: { error: "access_unavailable" } })
      : route.fulfill({ status: 200, json: { access: actor, revision: second } });
  });
  await page.goto("/?view=policies");
  await choose(page, first);
  const panel = current(page);
  await panel.getByRole("button", { name: "New draft revision" }).click();
  const draft = panel.getByRole("region", { name: "New draft revision" });
  await draft.getByLabel("Policy title").fill(second.title);
  await draft.getByLabel("Policy text").fill(second.content);
  const save = draft.getByRole("button", { name: "Save draft" });
  await save.press("Enter");
  await expect(draft.getByRole("alert")).toHaveText("Could not save the draft. Try again.");
  await save.press("Enter");
  await expect(page.getByRole("alert").filter({ hasText: "Draft revision 2 saved." })).toBeVisible();
  await expect(panel).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Save draft" })).toHaveCount(0);
  await page.getByRole("button", { name: "Retry loading policy" }).press("Enter");
  await expect(panel).toContainText("Revision 3 · Draft");
  await expect(panel).toContainText(third.content.split("\n")[0]!);
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(reads).toBe(3);
});

test("retries only the detail read when a saved draft response clears or rewrites the verified publication", async ({ page }) => {
  await session(page);
  await page.route(listPath, (route) => route.fulfill({ json: { access: actor, policies: [summary(published, published)], nextBefore: null } }));
  let reads = 0;
  await page.route(detailPath, (route) => {
    switch (++reads) {
      case 1: return route.fulfill({ json: detail(published, published) });
      case 2: return route.fulfill({ json: detail(second) });
      case 3: return route.fulfill({ json: detail(second, { ...published, content: "Altered supposedly published policy" }) });
      default: return route.fulfill({ json: detail(second, published) });
    }
  });
  let writes = 0;
  await page.route(revisePath, (route) => {
    writes += 1;
    return route.fulfill({ status: 201, json: { access: actor, revision: second } });
  });
  await page.goto("/?view=policies");
  await choose(page, first);
  const panel = current(page);
  await expect(page.getByRole("region", { name: "Latest published revision" })).toContainText("Revision 1");
  await panel.getByRole("button", { name: "New draft revision", exact: true }).press("Enter");
  const draft = panel.getByRole("region", { name: "New draft revision", exact: true });
  await draft.getByLabel("Policy title").fill(second.title);
  await draft.getByLabel("Policy text").fill(second.content);
  await draft.getByRole("button", { name: "Save draft", exact: true }).press("Enter");
  const recovery = page.getByRole("alert").filter({ hasText: "Draft revision 2 saved." });
  const retry = page.getByRole("button", { name: "Retry loading policy", exact: true });
  await expect(recovery).toBeVisible();
  await expect(panel).toHaveCount(0);
  await retry.press("Enter");
  await expect(recovery).toBeVisible();
  await expect(page.getByText("Altered supposedly published policy")).toHaveCount(0);
  await retry.press("Enter");
  await expect(panel).toContainText("Revision 2 · Draft");
  await expect(page.getByRole("region", { name: "Latest published revision" })).toContainText("<policy-example>");
  expect(writes).toBe(1);
  expect(reads).toBe(4);
});

test("reopening a policy retains the known publication from the authorized list through retries", async ({ page }) => {
  await session(page);
  await page.route(listPath, (route) => route.fulfill({ json: { access: actor,
    policies: [summary(second, published), summary(unrelated)], nextBefore: null } }));
  await page.route("**/api/program/policies/47", (route) => route.fulfill({ json: detail(unrelated) }));
  let reads = 0;
  await page.route(detailPath, (route) => {
    switch (++reads) {
      case 2: return route.fulfill({ json: detail(second) });
      case 3: return route.fulfill({ json: detail(second, { ...published,
        publication: { ...published.publication!, publishedAt: "2026-12-02T08:40:00Z" } }) });
      default: return route.fulfill({ json: detail(second, published) });
    }
  });
  await page.goto("/?view=policies");
  await choose(page, second);
  const latest = page.getByRole("region", { name: "Latest published revision" });
  await expect(latest).toContainText("Revision 1 · Published");
  await choose(page, unrelated);
  await expect(current(page)).toContainText(unrelated.content);
  await choose(page, second);
  const retry = page.getByRole("button", { name: "Retry loading policy", exact: true });
  await expect(retry).toBeVisible();
  await expect(latest).toHaveCount(0);
  await retry.press("Enter");
  await expect(retry).toBeVisible();
  await expect(latest).toHaveCount(0);
  await retry.press("Enter");
  await expect(latest).toContainText("<policy-example>");
  expect(reads).toBe(4);
});

for (const { status, available } of [{ status: 201, available: false }, { status: 200, available: true }]) {
  test(status === 201 ? "rejects a new review receipt that claims publication" : "accepts publication on a prior exact review replay", async ({ page }) => {
    let access: WorkspaceAccess | undefined = actor;
    await session(page, () => access);
    await page.route(listPath, (route) => route.fulfill({ json: { access: actor, policies: [summary(first)], nextBefore: null } }));
    let reads = 0;
    await page.route(detailPath, (route) => route.fulfill({ json: ++reads === 1 ? detail(first) : detail(published, published) }));
    await page.route(reviewPath, (route) => {
      if (!available) access = undefined;
      return route.fulfill({ status, json: { access: actor, revision: published } });
    });
    await page.goto("/?view=policies");
    await choose(page, first);
    const panel = current(page);
    const form = await enterReview(panel, "Approve revision");
    const receipt = page.waitForResponse(reviewPath);
    await form.getByRole("button", { name: "Record review", exact: true }).press("Enter");
    expect((await receipt).status()).toBe(status);
    if (available) {
      await expect(panel).toContainText("Revision 1 · Published");
      await expect(page.getByText("Review recorded for revision 1.", { exact: true })).toBeVisible();
      expect(reads).toBe(2);
    } else {
      await expect(panel).toHaveCount(0);
      await expect(page.getByText("Review recorded for revision 1.", { exact: true })).toHaveCount(0);
      expect(reads).toBe(1);
    }
  });
}

test("requires a deliberate current reload after a review conflicts with a later revision", async ({ page }) => {
  await session(page);
  await page.route(listPath, (route) => route.fulfill({ json: { access: actor, policies: [summary(first)], nextBefore: null } }));
  let reads = 0;
  await page.route(detailPath, (route) => route.fulfill({ json: detail(++reads === 1 ? first : second) }));
  let writes = 0;
  await page.route(reviewPath, (route) => {
    writes += 1;
    return route.fulfill({ status: 409, json: { error: "revision_changed" } });
  });
  await page.goto("/?view=policies");
  await choose(page, first);
  const panel = current(page);
  const review = await enterReview(panel, "Approve revision");
  await review.getByRole("button", { name: "Record review" }).press("Enter");
  await expect(page.getByRole("alert").filter({ hasText: "The policy revision changed." })).toBeVisible();
  await expect(panel).toHaveCount(0);
  expect(reads).toBe(1);
  await page.getByRole("button", { name: "Reload current policy" }).press("Enter");
  await expect(panel).toContainText("Revision 2 · Draft");
  await expect(page.getByRole("heading", { name: second.title, exact: true })).toBeFocused();
  expect(writes).toBe(1);
});

test("discards an earlier held denial after opening another scoped policy", async ({ page }) => {
  await session(page);
  await page.route(listPath, (route) => route.fulfill({ json: { access: actor, policies: [summary(first), summary(unrelated)], nextBefore: null } }));
  await page.route("**/api/program/policies/47", (route) => route.fulfill({ json: detail(unrelated) }));
  let release!: () => void;
  let finish!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(detailPath, async (route) => {
    await held;
    try {
      await route.fulfill({ status: 403, json: { error: "permission_denied" } });
    } catch {
      // The policy selection has changed and canceled this read.
    } finally {
      finish();
    }
  });
  await page.goto("/?view=policies");
  const read = page.waitForRequest(detailPath);
  try {
    await choose(page, first);
    await read;
    await choose(page, unrelated);
    await expect(current(page)).toContainText(unrelated.content);
  } finally {
    release();
    await settled;
  }
  await expect(current(page)).toContainText(unrelated.content);
  await expect(page.getByRole("heading", { name: unrelated.title, exact: true })).toBeFocused();
});

test("keeps direct Policies reads private to confirmed non-demo operators", async ({ page }) => {
  let access: WorkspaceAccess | undefined;
  await session(page, () => access);
  let reads = 0;
  await page.route(listPath, (route) => { reads += 1; return route.abort(); });
  await page.goto("/?view=policies");
  await expect(page.getByRole("heading", { name: "Sign in to view policies" })).toBeVisible();
  for (const restricted of [
    { ...actor, role: "reviewer" as const }, { ...actor, role: "tester" as const }, { ...actor, workspaceId: "demo" },
  ]) {
    access = restricted;
    await page.goto("/?view=policies");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect(page.getByRole("button", { name: "New policy" })).toHaveCount(0);
  }
  expect(reads).toBe(0);
});

test("rejects a successful publication receipt with altered policy text before exposing a result", async ({ page }) => {
  let access: WorkspaceAccess | undefined = actor;
  await session(page, () => access);
  await page.route(listPath, (route) => route.fulfill({ json: { access: actor, policies: [summary(approved)], nextBefore: null } }));
  await page.route(detailPath, (route) => route.fulfill({ json: detail(approved) }));
  const wrong = "Unrelated replacement policy text";
  await page.route(publishPath, (route) => {
    access = undefined;
    return route.fulfill({ status: 201, json: { access: actor, revision: { ...published, content: wrong } } });
  });
  await page.goto("/?view=policies");
  await choose(page, first);
  const panel = current(page);
  await panel.getByRole("button", { name: "Publish revision", exact: true }).press("Enter");
  const receipt = page.waitForResponse(publishPath);
  await panel.getByRole("button", { name: "Confirm publication", exact: true }).press("Enter");
  expect((await receipt).status()).toBe(201);
  await expect(panel).toHaveCount(0);
  await expect(page.getByText(wrong, { exact: true })).toHaveCount(0);
  await expect(page.getByText("Revision 1 published.", { exact: true })).toHaveCount(0);
});
