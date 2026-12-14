import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Comment = components["schemas"]["Comment"];
type CommentThread = components["schemas"]["CommentThread"];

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
  return { id, author, body, createdAt: "2026-12-10T09:30:00Z", mentions: [], mentionOpen: false, ...overrides };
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

/** Serves the comments of control 12 from `comments` (oldest first) and records what is posted. */
async function mockComments(page: Page, comments: Comment[]) {
  const posted: unknown[] = [];
  const done: string[] = [];
  await page.route("**/api/comments?*", (route) => {
    const url = new URL(route.request().url());
    expect(url.searchParams.get("recordKind")).toBe("control");
    expect(url.searchParams.get("recordId")).toBe("12");
    const thread: CommentThread = {
      access: operator,
      record: { kind: "control", id: "12", title: control.title, controlId: null },
      total: comments.length,
      comments: [...comments].reverse(),
      nextBefore: null,
      mentionable: [marcus, lena],
    };
    return route.fulfill({ json: thread });
  });
  await page.route("**/api/comments", (route) => {
    const body = route.request().postDataJSON() as { body: string; mentionMemberIds: string[] };
    posted.push(body);
    const saved = comment(String(100 + posted.length), priya, body.body, {
      createdAt: "2026-12-14T10:00:00Z",
      mentions: body.mentionMemberIds.map((id) => (id === "marcus-lee" ? marcus : lena)),
    });
    comments.push(saved);
    return route.fulfill({ status: 201, json: saved });
  });
  await page.route("**/api/comments/*/done", (route) => {
    const id = /\/api\/comments\/([^/]+)\/done/.exec(route.request().url())?.[1] ?? "";
    done.push(id);
    const index = comments.findIndex((entry) => entry.id === id);
    const marked: Comment = { ...comments[index]!, mentionOpen: false };
    comments[index] = marked;
    return route.fulfill({ json: marked });
  });
  return { posted, done };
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
    comment("7", marcus, "@Priya Shah does this cover hotfixes?", { mentions: [priya], mentionOpen: true }),
  ]);
  await page.goto("/controls/12?tab=comments");

  const region = page.getByRole("region", { name: "Comments" });
  const entry = region.getByRole("listitem").filter({ hasText: "hotfixes" });
  await expect(entry.getByText("Mentions you")).toBeVisible();
  await entry.getByRole("button", { name: "Mark done" }).click();
  await expect.poll(() => done).toEqual(["7"]);
  await expect(entry.getByText("Mentions you")).toHaveCount(0);
});
