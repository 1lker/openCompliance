import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { draftParts, draftToComment } from "../src/comments/transport";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Comment = components["schemas"]["Comment"];
type CommentThread = components["schemas"]["CommentThread"];
type RecordComments = components["schemas"]["RecordComments"];

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const priya = person("priya-shah", "Priya Shah");
const marcus = person("marcus-lee", "Marcus Lee");
const lena = person("lena-park", "Lena Park");

const control: Control = {
  id: "12",
  title: "Independent approval of production changes",
  objective: "Production changes are approved by someone other than the author.",
  scope: "Production repositories",
  ownerMemberId: "marcus-lee",
  ownerActive: true,
  owner: marcus,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  reviewIntervalMonths: 12,
  reviewDueOn: "2027-03-01",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-02" },
  evidenceCadence: null,
  automatedRule: null,
  createdByMemberId: "priya-shah",
  createdAt: "2026-03-01T09:00:00Z",
  revision: 1,
  revisedByMemberId: "priya-shah",
  revisedBy: priya,
  revisedAt: "2026-03-01T09:00:00Z",
};

function comment(id: string, author: typeof priya, body: string, overrides: Partial<Comment> = {}): Comment {
  return { id, replyToId: null, author, body, createdAt: "2026-12-10T09:30:00Z", editedAt: null, deleted: false, mentions: [], mentionOpen: false, files: [], ...overrides };
}

function thread(opening: Comment, replies: Comment[] = []): CommentThread {
  return { comment: opening, replies, resolution: null };
}

async function mockControl(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [["priya-shah", "Priya Shah"], ["marcus-lee", "Marcus Lee"]]) }));
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: { access: operator, entries: [], unknown: [] } }));
  await page.route(/\/api\/controls\/\d+\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/workspace/activity*", (route) =>
    route.fulfill({ json: { access: operator, events: [], nextBefore: null } }));
}

const fileLimits = { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf", "image/png", "image/jpeg", "text/plain", "text/csv"] };

/**
 * Serves the threads of control 12 from `threads` (oldest first) and records what is posted. A server without file
 * storage answers `fileLimits: null`.
 */
async function mockComments(page: Page, threads: CommentThread[], limits: RecordComments["fileLimits"] = fileLimits) {
  const posted: Record<string, unknown>[] = [];
  const done: string[] = [];
  const changes: string[] = [];
  const findComment = (id: string) => threads.flatMap((entry) => [entry.comment, ...entry.replies]).find((entry) => entry.id === id);
  await page.route("**/api/comments?*", (route) => {
    const url = new URL(route.request().url());
    expect(url.searchParams.get("recordKind")).toBe("control");
    expect(url.searchParams.get("recordId")).toBe("12");
    const answer: RecordComments = {
      access: operator,
      record: { kind: "control", id: "12", title: control.title, controlId: null },
      total: threads.reduce((sum, entry) => sum + 1 + entry.replies.length, 0),
      openThreads: threads.filter((entry) => entry.resolution === null).length,
      threads: [...threads].reverse(),
      nextBefore: null,
      mentionable: [marcus, lena],
      canComment: true,
      fileLimits: limits,
    };
    return route.fulfill({ json: answer });
  });
  await page.route("**/api/comments", (route) => {
    const body = route.request().postDataJSON() as { body: string; mentionMemberIds: string[]; replyToId?: string };
    posted.push(body);
    const saved = comment(String(100 + posted.length), priya, body.body, {
      replyToId: body.replyToId ?? null,
      createdAt: "2026-12-14T10:00:00Z",
      mentions: body.mentionMemberIds.map((id) => (id === "marcus-lee" ? marcus : lena)),
    });
    const parent = threads.find((entry) => entry.comment.id === body.replyToId);
    if (parent) parent.replies.push(saved);
    else threads.push(thread(saved));
    return route.fulfill({ status: 201, json: saved });
  });
  await page.route("**/api/comments/*/done", (route) => {
    const id = /\/api\/comments\/([^/]+)\/done/.exec(route.request().url())?.[1] ?? "";
    done.push(id);
    const marked: Comment = { ...findComment(id)!, mentionOpen: false };
    for (const entry of threads) {
      if (entry.comment.id === id) entry.comment = marked;
      entry.replies = entry.replies.map((reply) => (reply.id === id ? marked : reply));
    }
    return route.fulfill({ json: marked });
  });
  await page.route(/\/api\/comments\/[^/]+\/(resolve|reopen)$/, (route) => {
    const [, id = "", change = ""] = /\/api\/comments\/([^/]+)\/(resolve|reopen)$/.exec(route.request().url()) ?? [];
    changes.push(`${change}:${id}`);
    const index = threads.findIndex((entry) => entry.comment.id === id);
    threads[index] = {
      ...threads[index]!,
      resolution: change === "resolve" ? { by: priya, at: "2026-12-14T11:00:00Z" } : null,
    };
    return route.fulfill({ json: threads[index] });
  });
  const edits: { id: string; body: string }[] = [];
  const deletions: string[] = [];
  const replace = (changed: Comment) => {
    for (const entry of threads) {
      if (entry.comment.id === changed.id) entry.comment = changed;
      entry.replies = entry.replies.map((reply) => (reply.id === changed.id ? changed : reply));
    }
  };
  await page.route(/\/api\/comments\/[^/]+\/(edit|delete)$/, (route) => {
    const [, id = "", action = ""] = /\/api\/comments\/([^/]+)\/(edit|delete)$/.exec(route.request().url()) ?? [];
    const changed: Comment = action === "edit"
      ? { ...findComment(id)!, body: (route.request().postDataJSON() as { body: string }).body, editedAt: "2026-12-14T12:00:00Z" }
      : { ...findComment(id)!, body: "", deleted: true, mentionOpen: false };
    if (action === "edit") edits.push({ id, body: changed.body });
    else deletions.push(id);
    replace(changed);
    return route.fulfill({ json: changed });
  });
  const uploads: { id: string; fileName: string; contentType: string }[] = [];
  await page.route(/\/api\/comments\/[^/]+\/files\?/, (route) => {
    const url = new URL(route.request().url());
    const id = /\/api\/comments\/([^/]+)\/files/.exec(url.pathname)?.[1] ?? "";
    const fileName = url.searchParams.get("fileName") ?? "";
    uploads.push({ id, fileName, contentType: route.request().headers()["content-type"] ?? "" });
    if (fileName.startsWith("refused")) return route.fulfill({ status: 415, json: { error: "document_type_not_allowed" } });
    const file = { id: String(500 + uploads.length), fileName, contentType: "application/pdf", sizeBytes: 2048 };
    replace({ ...findComment(id)!, files: [...findComment(id)!.files, file] });
    return route.fulfill({ status: 201, json: file });
  });
  return { posted, done, changes, edits, deletions, uploads };
}

test("a comment that mentions a member is saved with the mention and shows in the conversation", async ({ page }) => {
  await mockControl(page);
  const { posted } = await mockComments(page, []);
  await page.goto("/controls/12?tab=comments");

  const region = page.getByRole("region", { name: "Comments" });
  await expect(region.getByText("No comments yet.", { exact: false })).toBeVisible();

  const input = region.getByRole("combobox", { name: "Comment on this control" });
  await input.click();
  await input.pressSequentially("Can you attach the release log @Mar");
  await page.getByRole("option", { name: "Marcus Lee" }).click();
  await input.pressSequentially(" please");
  await input.press("Enter");

  await expect.poll(() => posted.length).toBe(1);
  expect(posted[0]).toMatchObject({
    workspaceId: "northwind",
    memberId: "priya-shah",
    recordKind: "control",
    recordId: "12",
    mentionMemberIds: ["marcus-lee"],
  });
  expect((posted[0] as { body: string }).body).toMatch(/^Can you attach the release log @Marcus Lee\s+please$/);
  const entry = region.getByRole("listitem").filter({ hasText: "release log" });
  await expect(entry).toBeVisible();
  await expect(entry.getByText("@Marcus Lee")).toBeVisible();
});

test("a mention of the signed-in member is marked done from the conversation", async ({ page }) => {
  await mockControl(page);
  const { done } = await mockComments(page, [
    thread(comment("7", marcus, "@Priya Shah does this cover hotfixes?", { mentions: [priya], mentionOpen: true })),
  ]);
  await page.goto("/controls/12?tab=comments");

  const region = page.getByRole("region", { name: "Comments" });
  const entry = region.getByRole("listitem").filter({ hasText: "hotfixes" });
  await expect(entry.getByText("Mentions you")).toBeVisible();
  await entry.getByRole("button", { name: "Mark done" }).click();
  await expect.poll(() => done).toEqual(["7"]);
  await expect(entry.getByText("Mentions you")).toHaveCount(0);
});

test("a reply goes into its thread, and a resolved thread stays readable, names who resolved it and can be reopened", async ({ page }) => {
  await mockControl(page);
  const { posted, changes } = await mockComments(page, [
    thread(comment("7", marcus, "Does this cover hotfixes?")),
    thread(comment("8", lena, "The release log is attached.")),
  ]);
  await page.goto("/controls/12?tab=comments");

  const region = page.getByRole("region", { name: "Comments" });
  const hotfixes = region.getByRole("listitem").filter({ hasText: "hotfixes" });
  await hotfixes.getByRole("button", { name: "Reply" }).click();
  const reply = region.getByRole("combobox", { name: "Reply to Marcus Lee" });
  await expect(reply).toBeFocused();
  await reply.pressSequentially("Yes, they follow the same approval.");
  await reply.press("Enter");

  await expect.poll(() => posted.length).toBe(1);
  expect(posted[0]).toMatchObject({ recordKind: "control", recordId: "12", replyToId: "7" });
  const replies = hotfixes.getByRole("list", { name: "Replies to Marcus Lee" });
  await expect(replies.getByRole("listitem").filter({ hasText: "same approval" })).toBeVisible();
  await expect(region.getByRole("combobox", { name: "Reply to Marcus Lee" })).toHaveCount(0);

  await hotfixes.getByRole("button", { name: "Resolve" }).click();
  await expect.poll(() => changes).toEqual(["resolve:7"]);
  await expect(region.getByRole("listitem", { name: "Resolved thread started by Marcus Lee" })).toBeVisible();
  await expect(hotfixes.getByText("Does this cover hotfixes?")).toBeVisible();
  // A resolved thread folds its replies behind one trigger, and they stay one click away.
  await expect(hotfixes.getByText("same approval")).toBeHidden();
  await hotfixes.getByRole("button", { name: "1 reply" }).click();
  await expect(hotfixes.getByText("same approval")).toBeVisible();
  await expect(hotfixes.getByRole("button", { name: "Reply", exact: true })).toHaveCount(0);
  await expect(hotfixes.getByRole("button", { name: "Resolve" })).toHaveCount(0);
  const other = region.getByRole("listitem").filter({ hasText: "release log" });
  await expect(other.getByRole("button", { name: "Resolve" })).toBeVisible();

  await hotfixes.getByRole("button", { name: "Reopen" }).click();
  await expect.poll(() => changes).toEqual(["resolve:7", "reopen:7"]);
  await expect(hotfixes.getByRole("button", { name: "Reply", exact: true })).toBeVisible();
});

test(
  "a reply to a thread resolved meanwhile says so where it stays readable, and Reopen brings the reply box back with its text, a mention as a name",
  { tag: "@webkit" },
  async ({ page }) => {
    await mockControl(page);
    const threads = [thread(comment("7", marcus, "Does this cover hotfixes?"))];
    await mockComments(page, threads);
    await page.route("**/api/comments", (route) => {
      threads[0] = { ...threads[0]!, resolution: { by: marcus, at: "2026-12-14T10:30:00Z" } };
      return route.fulfill({ status: 409, json: { error: "comment_thread_resolved" } });
    });
    await page.goto("/controls/12?tab=comments");

    const region = page.getByRole("region", { name: "Comments" });
    const hotfixes = region.getByRole("listitem").filter({ hasText: "hotfixes" });
    await hotfixes.getByRole("button", { name: "Reply" }).click();
    const reply = region.getByRole("combobox", { name: "Reply to Marcus Lee" });
    await reply.pressSequentially("Ask @Len");
    await page.getByRole("option", { name: "Lena Park" }).click();
    await reply.pressSequentially(" to confirm");
    await reply.press("Enter");

    await expect(region.getByRole("listitem", { name: "Resolved thread started by Marcus Lee" })).toBeVisible();
    await expect(region.getByRole("combobox", { name: "Reply to Marcus Lee" })).toHaveCount(0);
    await expect(page.getByLabel("Notifications").getByText("This thread was resolved. Reopen it to reply.")).toBeVisible();

    await hotfixes.getByRole("button", { name: "Reopen" }).click();
    await expect(reply).toBeVisible();
    await expect(reply).toHaveText(/^Ask @Lena Park\s+to confirm$/);
    await expect(reply).not.toContainText("<@");
  },
);

const sendFailure = { status: 500, json: { error: "internal" } };

test("a reply that fails to send keeps its text in the reply box and says so in a toast", async ({ page }) => {
  await mockControl(page);
  await mockComments(page, [thread(comment("7", marcus, "Does this cover hotfixes?"))]);
  await page.route("**/api/comments", (route) => route.fulfill(sendFailure));
  await page.goto("/controls/12?tab=comments");

  const region = page.getByRole("region", { name: "Comments" });
  const hotfixes = region.getByRole("listitem").filter({ hasText: "hotfixes" });
  await hotfixes.getByRole("button", { name: "Reply" }).click();
  const reply = region.getByRole("combobox", { name: "Reply to Marcus Lee" });
  await reply.pressSequentially("They follow the same approval.");
  await reply.press("Enter");

  await expect(page.getByLabel("Notifications").getByText("Could not add your comment", { exact: false })).toBeVisible();
  await expect(reply).toHaveText("They follow the same approval.");
  await expect(reply).toBeFocused();
  await expect(hotfixes.getByRole("list", { name: "Replies to Marcus Lee" })).toHaveCount(0);
});

test(
  "a failed comment that mentions a member comes back with the mention as a name, and sending it again is the same request",
  { tag: "@webkit" },
  async ({ page }) => {
    await mockControl(page);
    const { posted } = await mockComments(page, []);
    const attempts: { requestId: string; body: string; mentionMemberIds: string[] }[] = [];
    let failing = true;
    await page.route("**/api/comments", (route) => {
      attempts.push(route.request().postDataJSON());
      return failing ? route.fulfill(sendFailure) : route.fallback();
    });
    await page.goto("/controls/12?tab=comments");

    const region = page.getByRole("region", { name: "Comments" });
    const input = region.getByRole("combobox", { name: "Comment on this control" });
    await input.click();
    await input.pressSequentially("Can you attach the release log @Mar");
    await page.getByRole("option", { name: "Marcus Lee" }).click();
    await input.pressSequentially(" please");
    await input.press("Enter");

    await expect(page.getByLabel("Notifications").getByText("Could not add your comment", { exact: false })).toBeVisible();
    await expect(input).toHaveText(/^Can you attach the release log @Marcus Lee\s+please$/);
    await expect(input).not.toContainText("<@");
    await expect(input).toBeFocused();
    await expect(region.getByRole("listitem")).toHaveCount(0);

    failing = false;
    await input.press("Enter");
    await expect.poll(() => posted.length).toBe(1);
    expect(attempts).toHaveLength(2);
    expect(attempts[1]).toEqual(attempts[0]);
    expect(attempts[1]?.mentionMemberIds).toEqual(["marcus-lee"]);
    await expect(input).toHaveText("");
    await expect(page.getByLabel("Notifications").getByText("Could not add your comment", { exact: false })).toHaveCount(0);
    await expect(region.getByRole("listitem").filter({ hasText: "release log" }).getByText("@Marcus Lee")).toBeVisible();
  },
);

test("a comment that is too long is not sent and stays in the box to be shortened", async ({ page }) => {
  await mockControl(page);
  const { posted } = await mockComments(page, []);
  await page.goto("/controls/12?tab=comments");

  const region = page.getByRole("region", { name: "Comments" });
  const input = region.getByRole("combobox", { name: "Comment on this control" });
  const tooLong = "a".repeat(4001);
  await input.fill(tooLong);
  await input.press("Enter");

  await expect(region.getByText("A comment can be at most 4,000 characters.")).toBeVisible();
  await expect(input).toHaveText(tooLong);
  expect(posted).toHaveLength(0);
});

test("a mention of someone who is no longer among the readers is neither sent nor put back as a member ID", () => {
  const draft = "Ask <@gone-member> and <@lena-park> to confirm";
  const sent = draftToComment(draft, [lena]);
  // The composer is told a mention was dropped, so it keeps the draft and says so instead of sending it.
  expect(sent).toEqual({ body: "Ask  and @Lena Park to confirm", mentionMemberIds: ["lena-park"], droppedMentions: 1 });
  expect(draftToComment("<@gone-member>", [lena])).toEqual({ body: "", mentionMemberIds: [], droppedMentions: 1 });
  const restored = draftParts(draft, [lena]).map((part) => ("mention" in part ? `@${part.mention.displayName}` : part.text)).join("");
  expect(restored).toBe(sent.body);
});

test("earlier comments that fail to load offer Retry where the button was, and Retry loads them", async ({ page }) => {
  await mockControl(page);
  let earlierFails = true;
  await page.route("**/api/comments?*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before !== null && earlierFails) return route.fulfill({ status: 500, json: { error: "internal" } });
    const answer: RecordComments = {
      access: operator,
      record: { kind: "control", id: "12", title: control.title, controlId: null },
      total: 2,
      openThreads: 2,
      threads: [before === null ? thread(comment("9", marcus, "Does this cover hotfixes?")) : thread(comment("8", lena, "The release log is attached."))],
      nextBefore: before === null ? "9" : null,
      mentionable: [marcus, lena],
      canComment: true,
      fileLimits,
    };
    return route.fulfill({ json: answer });
  });
  await page.goto("/controls/12?tab=comments");

  const region = page.getByRole("region", { name: "Comments" });
  await expect(region.getByText("Does this cover hotfixes?")).toBeVisible();
  await region.getByRole("button", { name: "Show earlier comments" }).click();
  await expect(region.getByText("Could not load earlier comments")).toBeVisible();
  await expect(region.getByRole("button", { name: "Show earlier comments" })).toHaveCount(0);

  earlierFails = false;
  await region.getByRole("button", { name: "Retry" }).click();
  await expect(region.getByText("The release log is attached.")).toBeVisible();
  await expect(region.getByText("Could not load earlier comments")).toHaveCount(0);
  await expect(region.getByRole("button", { name: "Show earlier comments" })).toHaveCount(0);
});

test("the author edits and deletes their own comment, and a deleted comment keeps the replies under it", async ({ page }) => {
  await mockControl(page);
  const { edits, deletions } = await mockComments(page, [
    thread(comment("7", priya, "Does this cover hotfixes?"), [comment("9", marcus, "Yes, hotfixes too.", { replyToId: "7" })]),
    thread(comment("8", marcus, "The release log is attached.")),
  ]);
  await page.goto("/controls/12?tab=comments");

  const region = page.getByRole("region", { name: "Comments" });
  const own = region.getByRole("listitem").filter({ hasText: "hotfixes?" }).first();
  // Only the author's own comment has the menu.
  await expect(region.getByRole("listitem").filter({ hasText: "release log" })
    .getByRole("button", { name: "Actions for your comment" })).toHaveCount(0);

  await own.getByRole("button", { name: "Actions for your comment" }).first().click();
  await page.getByRole("menuitem", { name: "Edit" }).click();
  const box = region.getByRole("textbox", { name: "Edit your comment" });
  await expect(box).toContainText("Does this cover hotfixes?");
  await box.press("End");
  await box.pressSequentially(" And rollbacks?");
  await box.press("Enter");
  await expect.poll(() => edits).toEqual([{ id: "7", body: "Does this cover hotfixes? And rollbacks?" }]);
  await expect(region.getByText("Does this cover hotfixes? And rollbacks?")).toBeVisible();
  await expect(region.getByText("Edited")).toBeVisible();

  await own.getByRole("button", { name: "Actions for your comment" }).first().click();
  await page.getByRole("menuitem", { name: "Delete" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Delete comment" }).click();
  await expect.poll(() => deletions).toEqual(["7"]);
  await expect(region.getByText("This comment was deleted.")).toBeVisible();
  await expect(region.getByText("Yes, hotfixes too.")).toBeVisible();
});

test(
  "files attached to a new comment are sent after it and listed under it to download",
  { tag: "@webkit" },
  async ({ page }) => {
    await mockControl(page);
    const { posted, uploads } = await mockComments(page, []);
    await page.goto("/controls/12?tab=comments");
    const region = page.getByRole("region", { name: "Comments" });
    await region.locator('input[type="file"]').setInputFiles([
      { name: "release-log.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 release log") },
      { name: "refused-scan.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 scan") },
      { name: "tool.exe", mimeType: "application/octet-stream", buffer: Buffer.from("MZ") },
    ]);
    const input = region.getByRole("combobox", { name: "Comment on this control" });
    await input.click();
    await input.pressSequentially("The release log is attached.");
    await input.press("Enter");

    await expect.poll(() => uploads.length).toBe(2);
    expect(posted).toHaveLength(1);
    expect(uploads.map((upload) => upload.fileName)).toEqual(["release-log.pdf", "refused-scan.pdf"]);
    expect(uploads[0]).toEqual({ id: "101", fileName: "release-log.pdf", contentType: "application/pdf" });
    const entry = region.getByRole("listitem").filter({ hasText: "The release log is attached." });
    await expect(entry.getByRole("link", { name: "release-log.pdf" })).toHaveAttribute("href", "/api/comments/101/files/501");
    await expect(page.getByLabel("Notifications").getByText("refused-scan.pdf could not be attached", { exact: false })).toBeVisible();
    await expect(input).toBeFocused();
  },
);

test("an edit made while the comment's files upload stays when the upload ends", async ({ page }) => {
  await mockControl(page);
  const { edits, uploads } = await mockComments(page, []);
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route(/\/api\/comments\/[^/]+\/files\?/, async (route) => {
    await held;
    await route.fallback();
  });
  await page.goto("/controls/12?tab=comments");
  const region = page.getByRole("region", { name: "Comments" });
  await region.locator('input[type="file"]').setInputFiles([
    { name: "a.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 a") },
  ]);
  const input = region.getByRole("combobox", { name: "Comment on this control" });
  await input.click();
  await input.pressSequentially("First text.");
  await input.press("Enter");

  const own = region.getByRole("listitem").filter({ hasText: "First text." }).first();
  await own.getByRole("button", { name: "Actions for your comment" }).click();
  await page.getByRole("menuitem", { name: "Edit" }).click();
  const box = region.getByRole("textbox", { name: "Edit your comment" });
  await box.press("End");
  await box.pressSequentially(" Second text.");
  await box.press("Enter");
  await expect.poll(() => edits).toEqual([{ id: "101", body: "First text. Second text." }]);

  release();
  await expect.poll(() => uploads.length).toBe(1);
  const entry = region.getByRole("listitem").filter({ hasText: "First text. Second text." });
  await expect(entry.getByRole("link", { name: "a.pdf" })).toBeVisible();
  await expect(region.getByText("First text. Second text.")).toBeVisible();
});

test("a server without file storage offers no file to attach", async ({ page }) => {
  await mockControl(page);
  await mockComments(page, [], null);
  await page.goto("/controls/12?tab=comments");
  const region = page.getByRole("region", { name: "Comments" });
  await expect(region.getByRole("combobox", { name: "Comment on this control" })).toBeVisible();
  await expect(region.locator('input[type="file"]')).toHaveCount(0);
});
