import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import {
  digest as auditDigest,
  mockOperatorWorld,
  northwindWorld,
  operator as auditOperator,
  priya as auditPriya,
} from "./support/auditTeamMocks";
import { person } from "./support/people";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

const sampleControl: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Every production deployment receives independent peer approval.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-11-20",
  reviewDueOn: "2026-11-20",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "continuous_automated",
  createdByMemberId: priya.id,
  createdAt: "2026-06-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

const secondControl: Control = {
  ...sampleControl,
  id: "14",
  title: "Quarterly access review",
  ownerMemberId: omar.id,
  owner: omar,
  nextReviewOn: "2026-12-12",
  reviewDueOn: "2026-12-12",
  reviewState: "due_soon",
};

async function mockControlsRegister(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        controls: [sampleControl, secondControl],
        nextBefore: null,
        hasMore: false,
        owners: [priya, omar],
      },
    }),
  );
  await page.route("**/api/controls/12*", (route) =>
    route.fulfill({ json: { access: operator, control: sampleControl } }),
  );
}

test("RegisterTable whole-row click opens peek, respects text selection and popup roles, and modifier-clicks open new tabs/windows", async ({ page, context }) => {
  await mockControlsRegister(page);
  // Keep new tabs opened by modifier-clicks mocked cleanly inside the same browser context.
  await context.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await context.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await context.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        controls: [sampleControl, secondControl],
        nextBefore: null,
        hasMore: false,
        owners: [priya, omar],
      },
    }),
  );
  await context.route("**/api/controls/12*", (route) =>
    route.fulfill({ json: { access: operator, control: sampleControl } }),
  );

  await page.goto("/controls");
  const row = page.getByRole("row").filter({ hasText: sampleControl.title });
  await expect(row).toBeVisible();
  const evidenceCell = row.getByRole("cell").filter({ hasText: "Current" });
  await expect(evidenceCell).toBeVisible();

  // 0. Clicking the row's selection checkbox toggles selection without opening the peek.
  const peekDialog = page.getByRole("dialog", { name: sampleControl.title });
  const checkbox = row.getByRole("checkbox");
  await checkbox.click();
  await expect(checkbox).toBeChecked();
  await expect(peekDialog).toHaveCount(0);
  await checkbox.click();
  await expect(checkbox).not.toBeChecked();

  // 1. Plain click on row whitespace activates the row's primary link (opens ControlPeek).
  const cellBox = await evidenceCell.boundingBox();
  expect(cellBox).not.toBeNull();
  await page.mouse.click(cellBox!.x + cellBox!.width - 6, cellBox!.y + cellBox!.height / 2);
  await expect(peekDialog).toBeVisible();
  await expect(page).toHaveURL(/[?&]peek=control%3A12(?:&|$)/);
  await page.keyboard.press("Escape");
  await expect(peekDialog).toHaveCount(0);

  // 2. Dragging across cell text to select it must not trigger row activation.
  // The cell's first text is the title link, which drags as a link; select plain text outside any link.
  const evidenceTextRect = await evidenceCell.evaluate((cell) => {
    const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT, {
      acceptNode: (text) =>
        text.textContent?.trim() && !text.parentElement?.closest("a")
          ? NodeFilter.FILTER_ACCEPT
          : NodeFilter.FILTER_SKIP,
    });
    const node = walker.nextNode();
    if (!node) return null;
    const range = document.createRange();
    range.selectNodeContents(node);
    const rect = range.getBoundingClientRect();
    return { x: rect.x, y: rect.y + rect.height / 2, endX: rect.x + rect.width };
  });
  expect(evidenceTextRect).not.toBeNull();
  await page.mouse.move(evidenceTextRect!.x + 2, evidenceTextRect!.y);
  await page.mouse.down();
  await page.mouse.move(evidenceTextRect!.endX - 2, evidenceTextRect!.y, { steps: 6 });
  await page.mouse.up();
  const selected = await page.evaluate(() => window.getSelection()?.toString() ?? "");
  expect(selected.length).toBeGreaterThan(0);
  await expect(peekDialog).toHaveCount(0);
  await page.evaluate(() => window.getSelection()?.removeAllRanges());

  // 3. Inline popup/listbox/dialog descendants inside a row must not trigger row activation.
  await evidenceCell.evaluate((cell) => {
    const listbox = document.createElement("div");
    listbox.setAttribute("role", "listbox");
    const option = document.createElement("div");
    option.setAttribute("role", "option");
    option.dataset.testInlineOption = "true";
    option.textContent = "Inline option";
    listbox.appendChild(option);
    cell.appendChild(listbox);
  });
  await evidenceCell.locator('[data-test-inline-option="true"]').click();
  await expect(peekDialog).toHaveCount(0);
  await evidenceCell.evaluate((cell) => {
    cell.querySelector('[role="listbox"]')?.remove();
  });

  // 4. Cmd (Meta), Ctrl, and Shift clicks on row whitespace open the title link in a new tab/window.
  for (const modifier of ["Meta", "Control", "Shift"] as const) {
    const box = await evidenceCell.boundingBox();
    expect(box).not.toBeNull();
    const [openedPage] = await Promise.all([
      context.waitForEvent("page", { timeout: 5000 }),
      evidenceCell.click({
        modifiers: [modifier],
        position: { x: Math.max(4, Math.floor(box!.width - 6)), y: Math.floor(box!.height / 2) },
      }),
    ]);
    await openedPage.waitForLoadState("domcontentloaded");
    expect(openedPage.url()).toMatch(/\/controls\?peek=control%3A12$/);
    const hasOpener = await openedPage.evaluate(() => window.opener !== null);
    expect(hasOpener).toBe(false);
    await openedPage.close();
    await expect(peekDialog).toHaveCount(0);
  }
});

test("ListRow has valid HTML, zero dead padding on interactive rows, and ignores portaled menus", async ({ page }) => {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/nonconformities*", (route) =>
    route.fulfill({ json: { access: auditOperator, nonconformities: [], total: 0, nextBefore: null } }),
  );

  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  const followUpEntry: components["schemas"]["AuditFeedbackEvent"] = {
    id: "101",
    kind: "follow_up",
    selection: { kind: "check", checkId: "check-1", evidenceRevisionDigest: auditDigest },
    followUpId: null,
    disposition: null,
    message: "Please confirm who approved the production deployment.",
    authorMemberId: auditPriya.memberId,
    author: person(auditPriya.memberId, "Priya Shah"),
    authorDisplayName: "Priya Shah",
    authorRole: "reviewer",
    recordedAt: "2026-12-10T22:35:00Z",
  };
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) =>
    route.fulfill({ json: { access: auditOperator, entries: [followUpEntry], nextBefore: null } }),
  );
  await page.route("**/api/audit-engagements/eng-1/follow-ups/101*", (route) =>
    route.fulfill({
      json: {
        access: auditOperator,
        followUp: {
          id: "101",
          selection: followUpEntry.selection,
          prompt: followUpEntry.message,
          authorMemberId: auditPriya.memberId,
          author: followUpEntry.author,
          authorDisplayName: "Priya Shah",
          recordedAt: followUpEntry.recordedAt,
          resolvedAt: null,
          resolvedByMemberId: null,
          resolvedBy: null,
          turnState: "waiting_on_operator",
          responses: [],
        },
      },
    }),
  );

  await page.goto("/?view=engagements&engagement=eng-1&section=feedback");
  const feedbackRegion = page.getByRole("region", { name: "Reviewer feedback" });
  const row = feedbackRegion.getByRole("listitem").first();
  await expect(row).toBeVisible();

  // 1. Valid HTML: no <div> nested inside phrasing <span> elements.
  const domAudit = await row.evaluate((li) => ({
    tag: li.tagName,
    cursor: getComputedStyle(li).cursor,
    divInSpan: li.querySelectorAll("span div").length,
  }));
  expect(domAudit.tag).toBe("LI");
  expect(domAudit.cursor).toBe("pointer");
  expect(domAudit.divInSpan).toBe(0);

  // 2. Clicking the top and bottom outer padding edges of the <li> activates the row (zero dead zone).
  const rowBox = await row.boundingBox();
  expect(rowBox).not.toBeNull();
  await page.mouse.click(rowBox!.x + rowBox!.width - 120, rowBox!.y + 2);
  await expect(page.getByRole("heading", { name: "Follow-up thread", exact: true })).toBeVisible();
  await page.goto("/?view=engagements&engagement=eng-1&section=feedback");
  await expect(row).toBeVisible();

  const rowBoxBottom = await row.boundingBox();
  expect(rowBoxBottom).not.toBeNull();
  await page.mouse.click(rowBoxBottom!.x + rowBoxBottom!.width - 120, rowBoxBottom!.y + rowBoxBottom!.height - 2);
  await expect(page.getByRole("heading", { name: "Follow-up thread", exact: true })).toBeVisible();
  await page.goto("/?view=engagements&engagement=eng-1&section=feedback");
  await expect(row).toBeVisible();

  // 3. Opening and clicking an item inside the row's portaled MoreMenu does not activate the row.
  await row.hover();
  const moreBtn = row.getByRole("button", { name: /Actions for/ });
  await moreBtn.click();
  await page.getByRole("menuitem", { name: /Inspect / }).click();
  await expect(page.getByRole("heading", { name: "Follow-up thread", exact: true })).toHaveCount(0);
});
