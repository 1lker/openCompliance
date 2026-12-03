import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";

type Link = components["schemas"]["EvidenceLink"];
type Attach = components["schemas"]["AttachEvidence"];
const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
const control: Control = {
  id: "12", title: "Approve production deployments",
  objective: "Capture an independent review of each production change.",
  scope: "Production repositories", ownerMemberId: operator.memberId, ownerActive: true,
  applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-02-12",
  createdByMemberId: operator.memberId, createdAt: "2026-12-01T01:00:00Z",
  revision: 1, revisedByMemberId: operator.memberId, revisedAt: "2026-12-01T01:00:00Z",
};
const otherControl: Control = { ...control, id: "13", title: "Review privileged access" };
const check: Check = {
  id: "check-12", title: "Deployment review", description: "Compare review and deployment times.",
  repository: "example/dispatch", checkedAt: "2026-12-01T01:16:55.123456Z",
  status: "failed", rule: "An independent approval must precede production deployment.", observations: [],
};
const firstDigest = "sha256:" + "a".repeat(64);
const secondDigest = "sha256:" + "b".repeat(64);
const priorLink: Link = {
  id: "2", controlRevision: 1, checkId: "check-11", checkTitle: "November release review",
  result: "insufficient_evidence", checkedAt: "2026-11-04T12:00:00.123456Z",
  evidenceRevisionDigest: "sha256:" + "c".repeat(64),
  linkedAt: "2026-12-01T01:17:00Z", linkedByMemberId: operator.memberId,
};

async function mockWorkspace(page: Page, getAccess = () => operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: getAccess() }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: {
    access: getAccess(), controls: [control, otherControl], nextBefore: null,
  } }));
}

function review(digest: string): ReviewResponse {
  return {
    ...operator, checkId: check.id, evidenceRevisionDigest: digest,
    disposition: "pending_review", currentDisposition: null, dispositionHistory: [],
    followUps: [], evidence: check,
  };
}

async function showLinks(page: Page, selected = control) {
  await page.getByRole("button", { name: selected.title, exact: true }).click();
  await page.getByRole("button", { name: "View linked evidence" }).click();
  return page.getByRole("region", { name: "Linked evidence" });
}

async function selectCheck(page: Page) {
  const button = page.getByRole("button", { name: new RegExp(check.title) });
  await expect(button).toBeEnabled();
  await button.focus();
  await button.press("Enter");
  return page.getByRole("region", { name: "Confirm linked evidence" });
}

function payload(revision: number, digest: string): Attach {
  return {
    workspaceId: operator.workspaceId, memberId: operator.memberId,
    expectedRevision: revision, checkId: check.id, evidenceRevisionDigest: digest,
  };
}

function attached(input: Attach): Link {
  return {
    id: "3", controlRevision: input.expectedRevision, checkId: check.id, checkTitle: check.title,
    result: check.status, checkedAt: check.checkedAt, evidenceRevisionDigest: input.evidenceRevisionDigest,
    linkedAt: "2026-12-01T01:18:00Z", linkedByMemberId: operator.memberId,
  };
}

test("pins an exact check, requires reselection after stale evidence and pages older links", async ({ page }) => {
  await mockWorkspace(page);
  let digest = firstDigest;
  let saved: Link | undefined;
  let sendConflict!: () => void;
  const heldConflict = new Promise<void>((resolve) => { sendConflict = resolve; });
  const submitted: Attach[] = [];
  await page.route("**/api/check-summaries?*", (route) => {
    expect(new URL(route.request().url()).searchParams.get("limit")).toBe("15");
    return route.fulfill({ json: { access: operator, checks: [check], nextCursor: null } });
  });
  await page.route("**/api/checks/check-12/review", (route) => route.fulfill({ json: review(digest) }));
  await page.route("**/api/controls/12/evidence-links*", async (route) => {
    if (route.request().method() === "POST") {
      const input = route.request().postDataJSON() as Attach;
      submitted.push(input);
      if (digest === firstDigest) {
        await heldConflict;
        digest = secondDigest;
        return route.fulfill({ status: 409, json: { error: "evidence_revision_changed" } });
      }
      saved = attached(input);
      return route.fulfill({ status: 201, json: { access: operator, link: saved } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "2") {
      return route.fulfill({ json: {
        access: operator, links: [{ ...priorLink, id: "1", checkId: "check-10", checkTitle: "October release review" }], nextBefore: null,
      } });
    }
    return route.fulfill({ json: { access: operator, links: saved ? [saved, priorLink] : [priorLink], nextBefore: "2" } });
  });

  await page.goto("/?view=controls");
  const links = await showLinks(page);
  await expect(links.getByText(priorLink.checkTitle)).toBeVisible();
  await links.getByRole("button", { name: "Load older links" }).click();
  await expect(links.getByText("October release review")).toBeVisible();
  await expect(links.getByText(priorLink.checkTitle)).toBeVisible();
  await expect(links.getByRole("button", { name: "Load older links" })).toHaveCount(0);
  await links.getByRole("button", { name: "Link evidence", exact: true }).click();
  await expect(links.getByRole("heading", { name: "Choose a check" })).toBeFocused();
  const confirmation = await selectCheck(page);
  await expect(confirmation.getByRole("heading")).toBeFocused();
  await expect(confirmation.getByText(check.title)).toBeVisible();
  await expect(confirmation.getByText("Failed", { exact: true })).toBeVisible();
  await expect(confirmation.getByText(firstDigest)).toBeVisible();
  await expect(confirmation.locator(`time[datetime="${check.checkedAt}"]`)).toBeVisible();
  const accessibility = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  try {
    await confirmation.getByRole("button", { name: "Confirm link" }).click();
    await expect(confirmation.getByRole("button", { name: "Cancel link" })).toBeDisabled();
  } finally {
    sendConflict();
  }
  await expect(links.getByRole("heading", { name: "Check revision changed" })).toBeFocused();
  await expect(confirmation).toHaveCount(0);
  expect(submitted).toEqual([payload(1, firstDigest)]);

  await links.getByRole("button", { name: "Choose evidence again" }).click();
  await selectCheck(page);
  await expect(confirmation.getByText(secondDigest)).toBeVisible();
  expect(submitted).toHaveLength(1);
  await confirmation.getByRole("button", { name: "Confirm link" }).click();
  await expect(links.getByRole("status").filter({ hasText: "Evidence linked." })).toBeVisible();
  await expect(links.getByRole("button", { name: "Link evidence", exact: true })).toBeFocused();
  const pinned = links.getByRole("listitem").filter({ hasText: check.title });
  await expect(pinned.getByText("Control revision 1")).toBeVisible();
  await expect(pinned.getByText(secondDigest)).toBeVisible();
  await expect(pinned.getByText("Failed", { exact: true })).toBeVisible();
  expect(submitted).toEqual([payload(1, firstDigest), payload(1, secondDigest)]);
});

test("reloads the latest control revision without selecting or attaching evidence again", async ({ page }) => {
  await mockWorkspace(page);
  await page.route("**/api/check-summaries?*", (route) => route.fulfill({ json: { access: operator, checks: [check], nextCursor: null } }));
  await page.route("**/api/checks/check-12/review", (route) => route.fulfill({ json: review(firstDigest) }));
  await page.route("**/api/controls/12/revisions*", (route) => route.fulfill({ json: {
    access: operator, revisions: [{ ...control, revision: 2 }], nextBefore: null,
  } }));
  const submitted: Attach[] = [];
  await page.route("**/api/controls/12/evidence-links*", (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: operator, links: [], nextBefore: null } });
    const input = route.request().postDataJSON() as Attach;
    submitted.push(input);
    return input.expectedRevision === 1
      ? route.fulfill({ status: 409, json: { error: "revision_changed" } })
      : route.fulfill({ status: 201, json: { access: operator, link: attached(input) } });
  });

  await page.goto("/?view=controls");
  const links = await showLinks(page);
  await links.getByRole("button", { name: "Link evidence", exact: true }).click();
  const confirmation = await selectCheck(page);
  await confirmation.getByRole("button", { name: "Confirm link" }).click();
  await expect(links.getByRole("heading", { name: "Control revision changed" })).toBeFocused();
  await links.getByRole("button", { name: "Reload control revision" }).click();
  await expect(page.getByRole("region", { name: control.title }).getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: control.title, exact: true })).toBeFocused();
  await expect(confirmation).toHaveCount(0);
  expect(submitted).toEqual([payload(1, firstDigest)]);
  await links.getByRole("button", { name: "Link evidence", exact: true }).click();
  await selectCheck(page);
  await confirmation.getByRole("button", { name: "Confirm link" }).click();
  await expect(links.getByRole("status").filter({ hasText: "Evidence linked." })).toBeVisible();
  expect(submitted).toEqual([payload(1, firstDigest), payload(2, firstDigest)]);
});

test("discards a held preview on control switch and rejects results from another member", async ({ page }) => {
  await mockWorkspace(page);
  let choiceAccess = operator;
  let releasePreview!: () => void;
  const heldPreview = new Promise<void>((resolve) => { releasePreview = resolve; });
  await page.route("**/api/check-summaries?*", (route) => route.fulfill({ json: { access: choiceAccess, checks: [check], nextCursor: null } }));
  await page.route("**/api/checks/check-12/review", async (route) => {
    await heldPreview;
    await route.fulfill({ json: review(firstDigest) }).catch(() => {});
  });
  let writes = 0;
  await page.route(/\/api\/controls\/\d+\/evidence-links(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") writes += 1;
    return route.fulfill({ json: { access: operator, links: [], nextBefore: null } });
  });

  try {
    await page.goto("/?view=controls");
    const links = await showLinks(page);
    await links.getByRole("button", { name: "Link evidence", exact: true }).click();
    const pending = page.waitForRequest("**/api/checks/check-12/review");
    await selectCheck(page);
    await pending;
    const canceled = page.waitForEvent("requestfailed", (request) => request.url().endsWith("/review"));
    await page.getByRole("button", { name: otherControl.title, exact: true }).click();
    await canceled;
    releasePreview();
    await expect(links).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Confirm link" })).toHaveCount(0);

    choiceAccess = { ...operator, memberId: "another-operator" };
    await page.getByRole("button", { name: "View linked evidence" }).click();
    await links.getByRole("button", { name: "Link evidence", exact: true }).click();
    await expect(page.getByRole("alert").filter({ hasText: "Could not load controls" })).toBeVisible();
    await expect(links).toHaveCount(0);
    await expect(page.getByText(check.title)).toHaveCount(0);
    expect(writes).toBe(0);
  } finally {
    releasePreview();
  }
});
