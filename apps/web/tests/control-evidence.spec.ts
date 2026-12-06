import { createHash } from "node:crypto";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { notifications } from "./support/toast";
import { truncateMiddle } from "../src/ui/truncate";
import { person } from "./support/people";

type Link = components["schemas"]["EvidenceLink"];
type Attach = components["schemas"]["AttachEvidence"];
const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
const linker = person(operator.memberId, "Priya Shah");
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
  linkedAt: "2026-12-01T01:17:00Z", linkedByMemberId: operator.memberId, linkedBy: linker,
};

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entryValue]) => entryValue !== undefined)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
    return `{${entries.map(([key, entryValue]) => `${JSON.stringify(key)}:${canonicalJson(entryValue)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function receiptDigest(workspaceId: string, evidence: Check, captureDigest: string | null = null): string {
  const tuple = `[${JSON.stringify(workspaceId)},${canonicalJson(evidence)},${JSON.stringify(captureDigest)}]`;
  return `sha256:${createHash("sha256").update(`oc-check-revision-v1\0${tuple}`).digest("hex")}`;
}

async function assertAccessibleAndContained(page: Page) {
  const accessibility = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
    page.viewportSize()!.width,
  );
}

async function assertTouchTarget(locator: Locator) {
  const box = await locator.boundingBox();
  expect(box).not.toBeNull();
  expect(box!.height).toBeGreaterThanOrEqual(44);
  expect(box!.width).toBeGreaterThanOrEqual(44);
}

async function mockWorkspace(
  page: Page,
  getAccess: () => WorkspaceAccess | undefined = () => operator,
  getControls: () => Control[] = () => [control, otherControl],
) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const access = getAccess();
    return access
      ? route.fulfill({ json: { access, controls: getControls(), nextBefore: null } })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
}

function review(digest: string, evidence: Check = check): ReviewResponse {
  return {
    ...operator, checkId: evidence.id, evidenceRevisionDigest: digest,
    disposition: "pending_review", currentDisposition: null, dispositionHistory: [],
    followUps: [], evidence,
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

function attached(input: Attach, sourceCheck: Check = check): Link {
  return {
    id: "3", controlRevision: input.expectedRevision, checkId: sourceCheck.id, checkTitle: sourceCheck.title,
    result: sourceCheck.status, checkedAt: sourceCheck.checkedAt, evidenceRevisionDigest: input.evidenceRevisionDigest,
    linkedAt: "2026-12-01T01:18:00Z", linkedByMemberId: operator.memberId, linkedBy: linker,
  };
}

test("pins an exact check, requires reselection after stale evidence and pages older links", { tag: "@matrix" }, async ({ page }) => {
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
  await expect(confirmation.getByText(truncateMiddle(firstDigest))).toBeVisible();
  await expect(confirmation.locator(`time[datetime="${check.checkedAt}"]`)).toBeVisible();
  await assertAccessibleAndContained(page);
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
  await expect(confirmation.getByText(truncateMiddle(secondDigest))).toBeVisible();
  expect(submitted).toHaveLength(1);
  await confirmation.getByRole("button", { name: "Confirm link" }).click();
  await expect(notifications(page).getByText("Evidence linked.")).toBeVisible();
  await expect(links.getByRole("button", { name: "Link evidence", exact: true })).toBeFocused();
  const pinned = links.getByRole("listitem").filter({ hasText: check.title });
  await expect(pinned.getByText("Control revision 1")).toBeVisible();
  await expect(pinned).not.toContainText("sha256:");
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
  await expect(notifications(page).getByText("Evidence linked.")).toBeVisible();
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

test("opens a verified pinned receipt, shows observations or empty state, and restores exact trigger focus", { tag: "@matrix" }, async ({ page }) => {
  const pinnedCaptureDigest = "sha256:" + "d".repeat(64);
  const pinnedCheck: Check = {
    id: "check-12",
    title: "Deployment review",
    description: "Compare review and deployment times across production branches.",
    repository: "example/dispatch-production-service",
    checkedAt: "2026-12-01T01:16:55.123456Z",
    status: "failed",
    rule: "An independent approval must precede every production deployment.",
    observations: [
      {
        id: "obs-deploy-42",
        label: "Unreviewed commit deployed",
        detail: "Commit 9f8e7d6c5b4a3210 reached production before reviewer sign-off.\nEnvironment: production-eu",
        recordedAt: "2026-12-01T01:16:50Z",
        source: "github://example/dispatch-production-service/deployments/42",
        identifiers: [{ label: "GitHub account", value: "4821907" }, { label: "Review", value: "9140233" }],
      },
    ],
  };
  const pinnedDigest = receiptDigest(operator.workspaceId, pinnedCheck, pinnedCaptureDigest);

  const emptyObsCheck: Check = {
    id: "check-11",
    title: "November release review",
    description: "Verify signed release tag approvals for the monthly cut.",
    repository: "example/releases",
    checkedAt: "2026-11-04T12:00:00.123456Z",
    status: "insufficient_evidence",
    rule: "Every release tag must carry a signed approval artifact.",
    observations: [],
  };
  const emptyObsDigest = receiptDigest(operator.workspaceId, emptyObsCheck, null);

  const pinnedLink: Link = {
    id: "3",
    controlRevision: 1,
    checkId: pinnedCheck.id,
    checkTitle: pinnedCheck.title,
    result: pinnedCheck.status,
    checkedAt: pinnedCheck.checkedAt,
    evidenceRevisionDigest: pinnedDigest,
    linkedAt: "2026-12-01T01:18:00Z",
    linkedByMemberId: operator.memberId, linkedBy: linker,
  };
  const emptyObsLink: Link = {
    ...priorLink,
    checkId: emptyObsCheck.id,
    checkTitle: emptyObsCheck.title,
    result: emptyObsCheck.status,
    checkedAt: emptyObsCheck.checkedAt,
    evidenceRevisionDigest: emptyObsDigest,
  };

  await mockWorkspace(page);
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [pinnedLink, emptyObsLink], nextBefore: null } }),
  );

  const liveCheckRequests: string[] = [];
  const receiptRequests: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (pathname === "/api/check-summaries" || pathname === "/api/checks/check-12/review") {
      liveCheckRequests.push(pathname);
    }
  });
  await page.route(`**/api/checks/check-12/review/revisions/${encodeURIComponent(pinnedDigest)}`, (route) => {
    receiptRequests.push(new URL(route.request().url()).pathname);
    return route.fulfill({
      json: {
        evidenceRevisionDigest: pinnedDigest,
        evidence: pinnedCheck,
        captureDigest: pinnedCaptureDigest,
      },
    });
  });
  await page.route(`**/api/checks/check-11/review/revisions/${encodeURIComponent(emptyObsDigest)}`, (route) => {
    receiptRequests.push(new URL(route.request().url()).pathname);
    return route.fulfill({
      json: {
        evidenceRevisionDigest: emptyObsDigest,
        evidence: emptyObsCheck,
        captureDigest: null,
      },
    });
  });

  await page.goto("/?view=controls");
  const links = await showLinks(page);
  const pinnedRow = links.getByRole("listitem").filter({ hasText: pinnedCheck.title });
  const inspectPinned = pinnedRow.getByRole("button", { name: "Inspect receipt" });
  await assertTouchTarget(inspectPinned);
  await inspectPinned.focus();
  await inspectPinned.press("Enter");

  const receiptRegion = links.getByRole("region", { name: "Pinned evidence receipt" });
  await expect(receiptRegion.getByRole("heading", { name: "Pinned evidence receipt" })).toBeFocused();
  await expect(receiptRegion.getByRole("heading", { name: pinnedCheck.title })).toBeVisible();
  await expect(receiptRegion.getByText("Failed", { exact: true })).toBeVisible();
  await expect(receiptRegion.getByText(pinnedCheck.id, { exact: true })).toBeVisible();
  await expect(receiptRegion.getByText(pinnedCheck.description)).toBeVisible();
  await expect(receiptRegion.getByText(pinnedCheck.repository, { exact: true })).toBeVisible();
  await expect(receiptRegion.getByText(pinnedCheck.rule)).toBeVisible();
  await expect(receiptRegion.getByText(pinnedDigest)).toBeVisible();
  await expect(receiptRegion.getByText(pinnedCaptureDigest)).toBeVisible();
  await expect(receiptRegion.locator(`time[datetime="${pinnedCheck.checkedAt}"]`)).toBeVisible();
  await expect(receiptRegion.locator(`time[datetime="${pinnedLink.linkedAt}"]`)).toBeVisible();
  // Who linked it is a name, never the member ID; the GitHub account and the review number sit under Details.
  await expect(receiptRegion.getByText("Linked by", { exact: true })).toBeVisible();
  await expect(receiptRegion.getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(receiptRegion.getByText(operator.memberId, { exact: true })).toHaveCount(0);
  await expect(receiptRegion.locator(".oc-identifier", { hasText: "4821907" })).toBeVisible();
  await expect(receiptRegion.locator(".oc-identifier", { hasText: "9140233" })).toBeVisible();
  await expect(receiptRegion.getByRole("button", { name: "Copy GitHub account", exact: true })).toBeVisible();
  await expect(receiptRegion.getByRole("button", { name: "Copy review", exact: true })).toBeVisible();
  await expect(receiptRegion.getByText("Control revision 1", { exact: true })).toBeVisible();
  await expect(receiptRegion.getByText("Current control revision", { exact: true })).toBeVisible();
  await expect(receiptRegion.getByLabel("Recorded observations").getByText("Unreviewed commit deployed")).toBeVisible();
  await expect(receiptRegion.getByText(/Commit 9f8e7d6c5b4a3210 reached production/)).toBeVisible();
  await expect(receiptRegion.locator('time[datetime="2026-12-01T01:16:50Z"]')).toBeVisible();
  await expect(receiptRegion.getByText("github://example/dispatch-production-service/deployments/42")).toBeVisible();
  expect(liveCheckRequests).toEqual([]);
  expect(receiptRequests).toEqual([`/api/checks/check-12/review/revisions/${encodeURIComponent(pinnedDigest)}`]);

  const hidePinned = pinnedRow.getByRole("button", { name: "Hide receipt" });
  await expect(hidePinned).toHaveAttribute("aria-expanded", "true");
  await assertTouchTarget(hidePinned);
  await assertTouchTarget(receiptRegion.getByRole("button", { name: "Close receipt" }));
  await assertAccessibleAndContained(page);

  // Switch directly to the second link and verify empty observations state + Escape focus return.
  const emptyObsRow = links.getByRole("listitem").filter({ hasText: emptyObsCheck.title });
  await emptyObsRow.getByRole("button", { name: "Inspect receipt" }).click();
  await expect(receiptRegion.getByRole("heading", { name: "Pinned evidence receipt" })).toBeFocused();
  await expect(receiptRegion.getByRole("heading", { name: emptyObsCheck.title })).toBeVisible();
  await expect(receiptRegion.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(receiptRegion.getByText("No observations were recorded for this check.")).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(receiptRegion).toHaveCount(0);
  await expect(emptyObsRow.getByRole("button", { name: "Inspect receipt" })).toBeFocused();
});

test("keeps pinned snapshot after live check changes and shows historic control revision after control edit", { tag: "@matrix" }, async ({ page }) => {
  const pinnedCheck: Check = {
    ...check,
    observations: [
      {
        id: "obs-pinned-1",
        label: "Unreviewed commit deployed",
        detail: "Original failure pinned on control revision 1.",
        recordedAt: "2026-12-01T01:16:50Z",
        source: "github://example/dispatch/deployments/42",
      },
    ],
  };
  const pinnedDigest = receiptDigest(operator.workspaceId, pinnedCheck, null);

  const liveChangedCheck: Check = {
    ...pinnedCheck,
    checkedAt: "2026-12-02T14:30:00Z",
    status: "passed",
    rule: "Updated live rule that was not active when control revision 1 was pinned.",
    observations: [
      {
        id: "obs-live-99",
        label: "Later live approval",
        detail: "Live check later passed, which must not overwrite the pinned receipt.",
        recordedAt: "2026-12-02T14:29:55Z",
        source: "github://example/dispatch/deployments/99",
      },
    ],
  };
  const liveChangedDigest = receiptDigest(operator.workspaceId, liveChangedCheck, null);

  let currentControl: Control = { ...control, revision: 1 };
  const pinnedLink: Link = {
    id: "3",
    controlRevision: 1,
    checkId: pinnedCheck.id,
    checkTitle: pinnedCheck.title,
    result: pinnedCheck.status,
    checkedAt: pinnedCheck.checkedAt,
    evidenceRevisionDigest: pinnedDigest,
    linkedAt: "2026-12-01T01:18:00Z",
    linkedByMemberId: operator.memberId, linkedBy: linker,
  };

  await mockWorkspace(page, () => operator, () => [currentControl, otherControl]);
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }),
  );
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
      currentControl = {
        ...currentControl,
        title: body.title,
        objective: body.objective,
        scope: body.scope,
        revision: body.expectedRevision + 1,
        revisedAt: "2026-12-02T15:00:00Z",
      };
      return route.fulfill({ status: 201, json: { access: operator, control: currentControl } });
    }
    return route.fulfill({ json: { access: operator, revisions: [currentControl], nextBefore: null } });
  });
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [pinnedLink], nextBefore: null } }),
  );

  const liveCheckRequests: string[] = [];
  const requestedReceiptDigests: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (pathname === "/api/check-summaries" || pathname === "/api/checks/check-12/review") {
      liveCheckRequests.push(pathname);
    }
  });
  await page.route("**/api/checks/check-12/review", (route) =>
    route.fulfill({ json: review(liveChangedDigest, liveChangedCheck) }),
  );
  await page.route(`**/api/checks/check-12/review/revisions/${encodeURIComponent(pinnedDigest)}`, (route) => {
    requestedReceiptDigests.push(pinnedDigest);
    return route.fulfill({
      json: { evidenceRevisionDigest: pinnedDigest, evidence: pinnedCheck, captureDigest: null },
    });
  });

  await page.goto("/?view=controls");
  await showLinks(page, currentControl);

  await page.getByRole("button", { name: "Edit control" }).click();
  const editForm = page.getByRole("dialog", { name: "Edit control definition" });
  await editForm.getByLabel("Objective").fill("Capture an independent review and release ticket before deployment.");
  await editForm.getByRole("button", { name: "Save revision" }).click();
  await expect(page.getByRole("region", { name: currentControl.title }).getByText("Revision 2", { exact: true })).toBeVisible();

  const updatedLinks = page.getByRole("region", { name: "Linked evidence" });
  const historicRow = updatedLinks.getByRole("listitem").filter({ hasText: pinnedCheck.title });
  await expect(historicRow.getByText("Control revision 1", { exact: true })).toBeVisible();
  await expect(historicRow.getByText("Historic control revision · Current revision 2")).toBeVisible();

  const historicTrigger = historicRow.getByRole("button", { name: "Inspect receipt" });
  await historicTrigger.click();
  const historicReceipt = updatedLinks.getByRole("region", { name: "Pinned evidence receipt" });
  await expect(historicReceipt.getByRole("heading", { name: "Pinned evidence receipt" })).toBeFocused();
  await expect(historicReceipt.getByText("Pinned to historic control revision 1. Current control is revision 2.")).toBeVisible();
  await expect(historicReceipt.getByText("Historic control revision (current revision 2)")).toBeVisible();
  await expect(historicReceipt.getByText("Failed", { exact: true })).toBeVisible();
  await expect(historicReceipt.getByText("Passed", { exact: true })).toHaveCount(0);
  await expect(historicReceipt.getByText("Later live approval")).toHaveCount(0);
  await expect(historicReceipt.getByText(pinnedDigest)).toBeVisible();
  expect(liveCheckRequests).toEqual([]);
  expect(requestedReceiptDigests).toEqual([pinnedDigest]);
  await assertAccessibleAndContained(page);

  await historicReceipt.getByRole("button", { name: "Close receipt" }).click();
  await expect(historicReceipt).toHaveCount(0);
  await expect(historicTrigger).toBeFocused();
});

test("preserves historic control context when opened from an older control revision URL", { tag: "@matrix" }, async ({ page }) => {
  const historicCheck: Check = {
    ...check,
    observations: [
      {
        id: "obs-hist-1",
        label: "Historic review check",
        detail: "Recorded under control revision 1.",
        recordedAt: "2026-12-01T01:16:00Z",
        source: "github://example/dispatch/pulls/19",
      },
    ],
  };
  const digest = receiptDigest(operator.workspaceId, historicCheck, null);
  const currentRevisionControl: Control = { ...control, revision: 2 };
  const historicLink: Link = {
    id: "3",
    controlRevision: 1,
    checkId: historicCheck.id,
    checkTitle: historicCheck.title,
    result: historicCheck.status,
    checkedAt: historicCheck.checkedAt,
    evidenceRevisionDigest: digest,
    linkedAt: "2026-12-01T01:18:00Z",
    linkedByMemberId: operator.memberId, linkedBy: linker,
  };

  await mockWorkspace(page, () => operator, () => [currentRevisionControl]);
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [currentRevisionControl, control], nextBefore: null } }),
  );
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [historicLink], nextBefore: null } }),
  );
  await page.route(`**/api/checks/check-12/review/revisions/${encodeURIComponent(digest)}`, (route) =>
    route.fulfill({ json: { evidenceRevisionDigest: digest, evidence: historicCheck, captureDigest: null } }),
  );

  await page.goto("/?view=controls&control=12&revision=1");
  await expect(page.getByText("Opened from revision 1. Showing current revision 2.")).toBeVisible();
  await page.getByRole("button", { name: "View linked evidence" }).click();
  const links = page.getByRole("region", { name: "Linked evidence" });
  const trigger = links.getByRole("button", { name: "Inspect receipt" });
  await trigger.click();

  const receiptRegion = links.getByRole("region", { name: "Pinned evidence receipt" });
  await expect(receiptRegion.getByRole("heading", { name: "Pinned evidence receipt" })).toBeFocused();
  await expect(
    receiptRegion.getByText("Pinned to historic control revision 1 (opened from historic control revision 1; current control is revision 2)."),
  ).toBeVisible();
  await expect(
    receiptRegion.getByText("Historic control revision (opened from revision 1; current revision 2)"),
  ).toBeVisible();
  await assertAccessibleAndContained(page);

  await receiptRegion.getByRole("button", { name: "Close receipt" }).click();
  await expect(trigger).toBeFocused();
});

test("handles 404 retry and close and rejects tampered or mismatched receipt payloads", { tag: "@matrix" }, async ({ page }) => {
  const validCheck: Check = {
    ...check,
    observations: [
      {
        id: "obs-valid",
        label: "Missing deployment approval",
        detail: "No independent review recorded.",
        recordedAt: "2026-12-01T01:16:40Z",
        source: "github://example/dispatch/deployments/7",
      },
    ],
  };
  const validDigest = receiptDigest(operator.workspaceId, validCheck, null);
  const statusMismatchCheck: Check = { ...validCheck, status: "passed" };
  const statusMismatchDigest = receiptDigest(operator.workspaceId, statusMismatchCheck, null);

  const validLink: Link = {
    id: "5",
    controlRevision: 1,
    checkId: validCheck.id,
    checkTitle: validCheck.title,
    result: "failed",
    checkedAt: validCheck.checkedAt,
    evidenceRevisionDigest: validDigest,
    linkedAt: "2026-12-01T01:18:00Z",
    linkedByMemberId: operator.memberId, linkedBy: linker,
  };
  const tamperedDigestLink: Link = {
    id: "4",
    controlRevision: 1,
    checkId: "check-tampered",
    checkTitle: "Tampered workspace check",
    result: "failed",
    checkedAt: validCheck.checkedAt,
    evidenceRevisionDigest: receiptDigest("foreign-workspace", {
      ...validCheck,
      id: "check-tampered",
      title: "Tampered workspace check",
    }, null),
    linkedAt: "2026-12-01T01:17:30Z",
    linkedByMemberId: operator.memberId, linkedBy: linker,
  };
  const mismatchedResultLink: Link = {
    id: "3",
    controlRevision: 1,
    checkId: validCheck.id,
    checkTitle: validCheck.title,
    result: "failed",
    checkedAt: validCheck.checkedAt,
    evidenceRevisionDigest: statusMismatchDigest,
    linkedAt: "2026-12-01T01:17:00Z",
    linkedByMemberId: operator.memberId, linkedBy: linker,
  };

  await mockWorkspace(page);
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({
      json: { access: operator, links: [validLink, tamperedDigestLink, mismatchedResultLink], nextBefore: null },
    }),
  );

  let validMode: "404" | "ok" = "404";
  await page.route(`**/api/checks/check-12/review/revisions/${encodeURIComponent(validDigest)}`, (route) =>
    validMode === "404"
      ? route.fulfill({ status: 404, json: { error: "not_found" } })
      : route.fulfill({ json: { evidenceRevisionDigest: validDigest, evidence: validCheck, captureDigest: null } }),
  );
  await page.route(
    `**/api/checks/check-tampered/review/revisions/${encodeURIComponent(tamperedDigestLink.evidenceRevisionDigest)}`,
    (route) =>
      route.fulfill({
        json: {
          evidenceRevisionDigest: tamperedDigestLink.evidenceRevisionDigest,
          evidence: { ...validCheck, id: "check-tampered", title: "Tampered workspace check" },
          captureDigest: null,
        },
      }),
  );
  await page.route(
    `**/api/checks/check-12/review/revisions/${encodeURIComponent(statusMismatchDigest)}`,
    (route) =>
      route.fulfill({
        json: {
          evidenceRevisionDigest: statusMismatchDigest,
          evidence: statusMismatchCheck,
          captureDigest: null,
        },
      }),
  );

  await page.goto("/?view=controls");
  const links = await showLinks(page);
  const listItems = links.getByRole("listitem");
  const firstRow = listItems.nth(0);
  const tamperedRow = listItems.nth(1);
  const mismatchRow = listItems.nth(2);

  const firstTrigger = firstRow.getByRole("button", { name: "Inspect receipt" });
  await firstTrigger.click();
  const receiptRegion = links.getByRole("region", { name: "Pinned evidence receipt" });
  await expect(receiptRegion.getByRole("heading", { name: "Pinned evidence receipt" })).toBeFocused();
  await expect(receiptRegion.getByRole("alert")).toContainText("Pinned evidence receipt unavailable.");
  await expect(receiptRegion.getByText(validCheck.rule)).toHaveCount(0);
  await assertTouchTarget(receiptRegion.getByRole("button", { name: "Retry" }));
  await assertTouchTarget(receiptRegion.getByRole("button", { name: "Close receipt" }));
  await assertAccessibleAndContained(page);

  await receiptRegion.getByRole("button", { name: "Close receipt" }).click();
  await expect(receiptRegion).toHaveCount(0);
  await expect(firstTrigger).toBeFocused();

  await firstTrigger.click();
  await expect(receiptRegion.getByRole("alert")).toContainText("Pinned evidence receipt unavailable.");
  validMode = "ok";
  await receiptRegion.getByRole("button", { name: "Retry" }).click();
  await expect(receiptRegion.getByRole("heading", { name: "Pinned evidence receipt" })).toBeFocused();
  await expect(receiptRegion.getByRole("heading", { name: validCheck.title })).toBeVisible();
  await expect(receiptRegion.getByText("Missing deployment approval")).toBeVisible();

  await tamperedRow.getByRole("button", { name: "Inspect receipt" }).click();
  await expect(receiptRegion.getByRole("alert")).toContainText("Pinned evidence receipt could not be verified.");
  await expect(receiptRegion.getByText(validCheck.rule)).toHaveCount(0);

  await mismatchRow.getByRole("button", { name: "Inspect receipt" }).click();
  await expect(receiptRegion.getByRole("alert")).toContainText("Pinned evidence receipt could not be verified.");
  await expect(receiptRegion.getByText("Passed", { exact: true })).toHaveCount(0);
  await expect(receiptRegion.getByText(validCheck.rule)).toHaveCount(0);

  await receiptRegion.getByRole("button", { name: "Close receipt" }).click();
  await expect(mismatchRow.getByRole("button", { name: "Inspect receipt" })).toBeFocused();
});

test("cancels stale receipt loads on link or control switch and enforces 401/403 access errors", async ({ page }) => {
  const validCheck: Check = {
    ...check,
    observations: [
      {
        id: "obs-valid",
        label: "Missing deployment approval",
        detail: "No independent review recorded.",
        recordedAt: "2026-12-01T01:16:40Z",
        source: "github://example/dispatch/deployments/7",
      },
    ],
  };
  const validDigest = receiptDigest(operator.workspaceId, validCheck, null);
  const secondCheck: Check = {
    ...priorLink,
    id: priorLink.checkId,
    title: priorLink.checkTitle,
    description: "Verify release approvals.",
    repository: "example/releases",
    status: priorLink.result,
    rule: "Release tag requires approval.",
    observations: [],
  };
  const secondLinkDigest = receiptDigest(operator.workspaceId, secondCheck, null);

  const firstLink: Link = {
    id: "5",
    controlRevision: 1,
    checkId: validCheck.id,
    checkTitle: validCheck.title,
    result: validCheck.status,
    checkedAt: validCheck.checkedAt,
    evidenceRevisionDigest: validDigest,
    linkedAt: "2026-12-01T01:18:00Z",
    linkedByMemberId: operator.memberId, linkedBy: linker,
  };
  const secondLink: Link = {
    ...priorLink,
    evidenceRevisionDigest: secondLinkDigest,
  };

  let sessionAccess: WorkspaceAccess | undefined = operator;
  await mockWorkspace(page, () => sessionAccess);
  await page.route(/\/api\/controls\/\d+\/evidence-links(?:\?|$)/, (route) => {
    if (route.request().url().includes("/controls/13/")) {
      return route.fulfill({ json: { access: operator, links: [], nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, links: [firstLink, secondLink], nextBefore: null } });
  });

  let validMode: "hold" | "403" = "hold";
  let releaseHeld!: () => void;
  let heldPromise = new Promise<void>((resolve) => { releaseHeld = resolve; });

  await page.route(`**/api/checks/check-12/review/revisions/${encodeURIComponent(validDigest)}`, async (route) => {
    if (validMode === "403") {
      sessionAccess = undefined;
      return route.fulfill({ status: 403, json: { error: "forbidden" } });
    }
    await heldPromise;
    return route.fulfill({
      json: { evidenceRevisionDigest: validDigest, evidence: validCheck, captureDigest: null },
    }).catch(() => {});
  });
  await page.route(`**/api/checks/check-11/review/revisions/${encodeURIComponent(secondLinkDigest)}`, (route) =>
    route.fulfill({ json: { evidenceRevisionDigest: secondLinkDigest, evidence: secondCheck, captureDigest: null } }),
  );

  try {
    await page.goto("/?view=controls");
    const links = await showLinks(page);
    const firstRow = links.getByRole("listitem").nth(0);
    const secondRow = links.getByRole("listitem").nth(1);
    const firstTrigger = firstRow.getByRole("button", { name: "Inspect receipt" });

    const heldRequest = page.waitForRequest(`**/api/checks/check-12/review/revisions/${encodeURIComponent(validDigest)}`);
    await firstTrigger.click();
    await heldRequest;
    const receiptRegion = links.getByRole("region", { name: "Pinned evidence receipt" });
    await expect(receiptRegion.getByText("Loading pinned evidence receipt")).toBeVisible();

    const abortedOnSwitch = page.waitForEvent("requestfailed", (req) => req.url().includes(encodeURIComponent(validDigest)));
    await secondRow.getByRole("button", { name: "Inspect receipt" }).click();
    await abortedOnSwitch;
    releaseHeld();
    await expect(receiptRegion.getByRole("heading", { name: secondCheck.title })).toBeVisible();
    await expect(receiptRegion.getByText("Missing deployment approval")).toHaveCount(0);

    heldPromise = new Promise<void>((resolve) => { releaseHeld = resolve; });
    const heldControlSwitch = page.waitForRequest(`**/api/checks/check-12/review/revisions/${encodeURIComponent(validDigest)}`);
    await firstTrigger.click();
    await heldControlSwitch;
    const abortedOnControlChange = page.waitForEvent("requestfailed", (req) => req.url().includes(encodeURIComponent(validDigest)));
    await page.getByRole("button", { name: otherControl.title, exact: true }).click();
    await abortedOnControlChange;
    releaseHeld();
    await expect(page.getByRole("region", { name: "Pinned evidence receipt" })).toHaveCount(0);

    await page.getByRole("button", { name: control.title, exact: true }).click();
    await page.getByRole("button", { name: "View linked evidence" }).click();
    validMode = "403";
    await links.getByRole("listitem").nth(0).getByRole("button", { name: "Inspect receipt" }).click();
    await expect(links).toHaveCount(0);
    // The refusal reads the session again, and the session has ended.
    await expect(page.getByRole("heading", { name: "Sign in to view controls" })).toBeVisible();
  } finally {
    releaseHeld();
  }
});
