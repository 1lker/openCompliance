import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { fieldError } from "./support/fields";
import { person } from "./support/people";
import { expectOneToastOnly, notifications } from "./support/toast";
import { chosenPerson, memberPage } from "./support/personPicker";

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
const first: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: "former-owner",
  ownerActive: false,
  owner: person("former-owner", "Marco Alvarez", false),
  applicability: "excluded",
  applicabilityRationale: "Production releases are managed by the hosting partner.",
  nextReviewOn: "2027-02-12",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: "alpha-operator",
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: "alpha-operator",
  revisedAt: "2026-12-02T12:00:00Z",
};

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

test("creates a definition with an active operator owner and retries the exact request", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route("**/api/workspace/members?*", (route) => {
    expect(new URL(route.request().url()).searchParams.get("role")).toBe("operator");
    return route.fulfill({ json: memberPage(operator, [["alpha-operator", "Oscar Operator"]]) });
  });
  const submitted: components["schemas"]["CreateControl"][] = [];
  await page.route(controlsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, controls: [], nextBefore: null } });
    const body = route.request().postDataJSON() as components["schemas"]["CreateControl"];
    submitted.push(body);
    if (submitted.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, ...definition } = body;
    return route.fulfill({ status: 201, json: {
      access: operator,
      control: { ...first, ...definition, ownerActive: true },
    } });
  });

  await page.goto("/?view=controls");
  await expect(page.getByRole("heading", { name: "No controls yet" })).toBeVisible();
  await page.getByRole("button", { name: "New control" }).click();
  const form = page.getByRole("dialog", { name: "New control" });
  await form.getByLabel(/^Title/i).fill(first.title);
  await form.getByLabel(/^Objective/i).fill(first.objective);
  await form.getByLabel(/^Scope/i).fill(first.scope);
  await expect(chosenPerson(form, "Control owner")).toHaveText("Oscar Operator");
  await form.getByRole("radio", { name: "Excluded" }).check();
  await form.getByLabel(/^Next review date/i).fill(first.nextReviewOn);
  const save = form.getByRole("button", { name: "Save control" });
  await save.click();
  await expect(fieldError(form, "Enter a rationale for excluding this control.")).toBeVisible();
  expect(submitted).toHaveLength(0);

  await form.getByLabel(/^Applicability rationale/i).fill(first.applicabilityRationale!);
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save this control. Try again." })).toBeVisible();
  await save.click();
  await expect(notifications(page).getByText("Control saved.")).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(page.getByRole("dialog", { name: first.title })).toBeVisible();
  await expect(page).toHaveURL(/[?&]peek=control%3A12(?:&|$)/);
  // Closing the peek returns the toast viewport from the drawer layer to the root layer outside <main>.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: first.title })).toHaveCount(0);
  await expectOneToastOnly(page);
  expect(submitted).toHaveLength(2);
  expect(submitted[0]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^[0-9a-f]{32}$/),
    title: first.title,
    objective: first.objective,
    scope: first.scope,
    ownerMemberId: operator.memberId,
    applicability: first.applicability,
    applicabilityRationale: first.applicabilityRationale,
    nextReviewOn: first.nextReviewOn,
  });
  expect(submitted[1]).toEqual(submitted[0]);
});

test("reloads an outdated definition explicitly, retries a revision and browses immutable history", async ({ page }) => {
  await mockSession(page, () => operator);
  const original: Control = { ...first, ownerMemberId: operator.memberId, ownerActive: true };
  const latest: Control = {
    ...original,
    revision: 2,
    objective: "Concurrent review objective",
    scope: "Production and shared service repositories",
    applicabilityRationale: "Review scope updated after a service transfer.",
    revisedByMemberId: "another-operator",
    revisedAt: "2026-12-03T09:00:00Z",
  };
  const saved: Control = {
    ...latest,
    revision: 3,
    objective: "Verify the production review and owner",
    revisedByMemberId: operator.memberId,
    revisedAt: "2026-12-03T10:00:00Z",
  };
  const submissions: components["schemas"]["ReviseControl"][] = [];
  let historyReads = 0;
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [original], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "GET") {
      historyReads += 1;
      const before = new URL(route.request().url()).searchParams.get("before");
      if (before) {
        expect(before).toBe("2");
        return route.fulfill({ json: { access: operator, revisions: [original], nextBefore: null } });
      }
      const revisions = submissions.length < 4 ? [latest] : [saved, latest];
      return route.fulfill({ json: { access: operator, revisions, nextBefore: "2" } });
    }
    submissions.push(route.request().postDataJSON());
    if (submissions.length === 1) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    if (submissions.length === 2) return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
    if (submissions.length === 3) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({ status: 200, json: { access: operator, control: saved } });
  });

  await page.goto("/?view=controls");
  await page.getByRole("link", { name: original.title }).click();
  const peek = page.getByRole("dialog", { name: original.title, exact: true });
  await expect(peek.getByText(original.objective, { exact: true })).toBeVisible();
  expect(historyReads).toBe(0);

  await peek.getByRole("button", { name: `Actions for ${original.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control" });
  const objective = form.getByLabel(/^Objective/i);
  const save = form.getByRole("button", { name: "Save changes" });
  await expect(objective).toHaveValue(original.objective);
  await objective.fill("My stale draft");
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "This control has a newer revision" })).toBeVisible();
  await expect(save).toHaveCount(0);
  await expect(objective).toBeDisabled();
  expect(historyReads).toBe(0);

  await form.getByRole("button", { name: "Load latest revision" }).click();
  await expect(objective).toHaveValue(latest.objective);
  expect(historyReads).toBe(1);
  await objective.fill("My updated draft");
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "This request conflicts with an existing control" })).toBeVisible();
  await expect(form.getByRole("button", { name: "Load latest revision" })).toHaveCount(0);

  await objective.fill(saved.objective);
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save this control" })).toBeVisible();
  await save.click();
  await expect(notifications(page).getByText("Control revision saved.")).toBeVisible();
  await expect(peek.getByText(saved.objective, { exact: true })).toBeVisible();
  expect(submissions.map(({ expectedRevision }) => expectedRevision)).toEqual([1, 2, 2, 2]);
  expect(submissions[1]?.requestId).not.toBe(submissions[0]?.requestId);
  expect(submissions[2]?.requestId).not.toBe(submissions[1]?.requestId);
  expect(submissions[3]).toEqual(submissions[2]);

  // Open the full record from the peek and browse immutable revisions on the History tab.
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(/\/controls\/12/);
  await page.getByRole("tab", { name: "History", exact: true }).click();
  await expect(page).toHaveURL(/\/controls\/12\?tab=history/);
  const history = page.getByRole("region", { name: "Revision history" });
  await expect(history).toContainText("Revision 2");
  await expect(history).toContainText("Unknown member");
  await expect(history).not.toContainText("another-operator");
  await expect(history.locator(`time[datetime="${latest.revisedAt}"]`)).toBeVisible();
  await history.getByRole("button", { name: "Load older revisions" }).click();
  const rev1 = history.getByRole("listitem").filter({ hasText: "Revision 1" });
  await expect(rev1).toBeVisible();
  await rev1.getByRole("button", { name: /Show full revision/ }).click();
  await expect(rev1.getByText(original.objective, { exact: true })).toBeVisible();
  await expect(rev1.getByText(original.scope, { exact: true })).toBeVisible();
  await expect(rev1.getByText(original.applicabilityRationale!, { exact: true })).toBeVisible();
  await expect(history.getByRole("button", { name: "Edit control" })).toHaveCount(0);
  await expect(history.getByRole("button", { name: "Load older revisions" })).toHaveCount(0);
});
