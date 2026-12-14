import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { person } from "./support/people";
import { notifications } from "./support/toast";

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
      ? route.fulfill({ json: { access, controls: getControls(), nextBefore: null, hasMore: false, owners: [] } })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route(/\/api\/controls\/\d+\/revisions(?:\?|$)/, (route) => {
    const access = getAccess();
    if (!access) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    const match = /\/api\/controls\/(\d+)\/revisions/.exec(route.request().url());
    const items = getControls();
    const found = items.find((item) => item.id === match?.[1]) ?? items[0]!;
    return route.fulfill({ json: { access, revisions: [found], nextBefore: null } });
  });
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: getAccess(), items: [], nextAfter: null } }),
  );
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: getAccess(), version: 1, changes: [] } }),
  );
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: getAccess(), requests: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: getAccess(), evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: getAccess(), pins: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: getAccess(), configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: getAccess(), controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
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
  await page.goto(`/controls/${selected.id}`);
  const links = page.getByRole("region", { name: "Linked checks" });
  await expect(links).toBeVisible();
  return links;
}

async function openLinkCheckDrawer(page: Page) {
  await page.getByRole("region", { name: "Evidence items", exact: true }).getByRole("button", { name: "Add evidence", exact: true }).click();
  await page.getByRole("menuitem", { name: "Link check", exact: true }).click();
  return page.getByRole("dialog", { name: "Link check", exact: true });
}

async function selectCheck(page: Page) {
  const drawer = page.getByRole("dialog", { name: "Link check", exact: true });
  const button = drawer.getByRole("button", { name: new RegExp(check.title) });
  await expect(button).toBeEnabled();
  await button.focus();
  await button.press("Enter");
  await expect(drawer.getByText(/Step 2 of 2/)).toBeVisible();
  return drawer;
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

test("pins an exact check in a FormDrawer, requires reselection after stale evidence and pages older links", async ({ page }) => {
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

  const links = await showLinks(page);
  await expect(links.getByText(priorLink.checkTitle)).toBeVisible();
  await links.getByRole("button", { name: "Go to next page" }).click();
  await expect(links.getByText("October release review")).toBeVisible();
  await expect(links.getByText(priorLink.checkTitle)).toHaveCount(0);
  await expect(links.getByRole("button", { name: "Go to next page" })).toBeDisabled();
  await links.getByRole("button", { name: "Go to previous page" }).click();
  await expect(links.getByText(priorLink.checkTitle)).toBeVisible();
  await expect(links.getByText("October release review")).toHaveCount(0);

  const drawer = await openLinkCheckDrawer(page);
  await expect(drawer.getByText(/Step 1 of 2/)).toBeVisible();
  await selectCheck(page);
  await expect(drawer.getByText(check.title)).toBeVisible();
  await expect(drawer.getByText("Failed", { exact: true })).toBeVisible();
  await expect(drawer.locator(`time[datetime="${check.checkedAt}"]`)).toBeVisible();
  try {
    await drawer.getByRole("button", { name: "Link check", exact: true }).click();
    await expect(drawer.getByRole("button", { name: "Cancel", exact: true })).toBeDisabled();
  } finally {
    sendConflict();
  }
  await expect(drawer.getByText("Check revision changed")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Link check", exact: true })).toHaveCount(0);
  expect(submitted).toEqual([payload(1, firstDigest)]);

  await drawer.getByRole("button", { name: "Choose check again" }).click();
  await selectCheck(page);
  expect(submitted).toHaveLength(1);
  await drawer.getByRole("button", { name: "Link check", exact: true }).click();
  await expect(notifications(page).getByText("Evidence linked.")).toBeVisible();
  await expect(drawer).toHaveCount(0);
  const pinned = links.getByRole("listitem").filter({ hasText: check.title });
  await expect(pinned).not.toContainText("sha256:");
  await expect(pinned.getByText("Failed", { exact: true })).toBeVisible();
  expect(submitted).toEqual([payload(1, firstDigest), payload(1, secondDigest)]);
});

test("reloads the latest control revision without selecting or attaching evidence again", async ({ page }) => {
  await mockWorkspace(page);
  await page.route("**/api/check-summaries?*", (route) => route.fulfill({ json: { access: operator, checks: [check], nextCursor: null } }));
  await page.route("**/api/checks/check-12/review", (route) => route.fulfill({ json: review(firstDigest) }));
  let stale = false;
  await page.route("**/api/controls/12/revisions*", (route) => route.fulfill({ json: {
    access: operator, revisions: [stale ? { ...control, revision: 2 } : control], nextBefore: null,
  } }));
  const submitted: Attach[] = [];
  await page.route("**/api/controls/12/evidence-links*", (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: operator, links: [], nextBefore: null } });
    const input = route.request().postDataJSON() as Attach;
    submitted.push(input);
    if (input.expectedRevision === 1) {
      stale = true;
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    return route.fulfill({ status: 201, json: { access: operator, link: attached(input) } });
  });

  await page.goto(`/controls/${control.id}`);
  await openLinkCheckDrawer(page);
  const drawer = await selectCheck(page);
  await drawer.getByRole("button", { name: "Link check", exact: true }).click();
  await expect(drawer.getByText("Control revision changed")).toBeVisible();
  await drawer.getByRole("button", { name: "Reload control revision" }).click();
  await expect(page.getByText(/^Revision 2\b/)).toBeVisible();
  await expect(drawer).toHaveCount(0);
  expect(submitted).toEqual([payload(1, firstDigest)]);
  await openLinkCheckDrawer(page);
  await selectCheck(page);
  await drawer.getByRole("button", { name: "Link check", exact: true }).click();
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
    await page.goto(`/controls/${control.id}`);
    const drawer = await openLinkCheckDrawer(page);
    const pending = page.waitForRequest("**/api/checks/check-12/review");
    await drawer.getByRole("button", { name: new RegExp(check.title) }).click();
    await pending;
    const canceled = page.waitForEvent("requestfailed", (request) => request.url().endsWith("/review"));
    await page.goto(`/controls/${otherControl.id}`);
    await canceled;
    releasePreview();
    await expect(page.getByRole("heading", { name: otherControl.title, exact: true })).toBeVisible();
    await expect(page.getByRole("dialog", { name: "Link check" })).toHaveCount(0);

    choiceAccess = { ...operator, memberId: "another-operator" };
    await page.getByRole("region", { name: "Evidence items", exact: true }).getByRole("button", { name: "Add evidence", exact: true }).click();
    await page.getByRole("menuitem", { name: "Link check", exact: true }).click();
    await expect(page.getByRole("alert").filter({ hasText: "Control unavailable" })).toBeVisible();
    await expect(page.getByText(check.title)).toHaveCount(0);
    expect(writes).toBe(0);
  } finally {
    releasePreview();
  }
});

test("opens a verified pinned receipt in an InfoDrawer peek with shortened Identifiers, shows observations or empty state, and restores exact trigger focus", async ({ page }) => {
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

  const links = await showLinks(page);
  const pinnedRow = links.getByRole("listitem").filter({ hasText: pinnedCheck.title });
  const inspectPinned = pinnedRow.getByRole("button", { name: "Inspect receipt" });
  await inspectPinned.focus();
  await inspectPinned.press("Enter");

  const receiptPeek = page.getByRole("dialog", { name: "Pinned evidence receipt", exact: true });
  await expect(receiptPeek).toBeVisible();
  await expect(receiptPeek.getByText(pinnedCheck.title, { exact: true }).first()).toBeVisible();
  await expect(receiptPeek.getByText("Failed", { exact: true })).toBeVisible();
  await expect(receiptPeek.getByText(pinnedCheck.id, { exact: true })).toBeVisible();
  await expect(receiptPeek.getByText(pinnedCheck.description)).toBeVisible();
  await expect(receiptPeek.getByText(pinnedCheck.repository, { exact: true })).toBeVisible();
  await expect(receiptPeek.getByText(pinnedCheck.rule)).toBeVisible();
  await expect(receiptPeek.getByText(truncateMiddle(pinnedDigest))).toBeVisible();
  await expect(receiptPeek.getByText(truncateMiddle(pinnedCaptureDigest))).toBeVisible();
  await expect(receiptPeek).not.toContainText(pinnedDigest);
  await expect(receiptPeek).not.toContainText(pinnedCaptureDigest);
  await expect(receiptPeek.getByRole("button", { name: "Copy check", exact: true })).toBeVisible();
  await expect(receiptPeek.getByRole("button", { name: "Copy revision fingerprint", exact: true })).toBeVisible();
  await expect(receiptPeek.getByRole("button", { name: "Copy capture fingerprint", exact: true })).toBeVisible();
  await expect(receiptPeek.locator(`time[datetime="${pinnedCheck.checkedAt}"]`)).toBeVisible();
  await expect(receiptPeek.locator(`time[datetime="${pinnedLink.linkedAt}"]`)).toBeVisible();
  // Who linked it is a name, never the member ID; the GitHub account and the review number sit under Details.
  await expect(receiptPeek.getByText("Linked by", { exact: true })).toBeVisible();
  await expect(receiptPeek.getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(receiptPeek.getByText(operator.memberId, { exact: true })).toHaveCount(0);
  await expect(receiptPeek.locator(".oc-identifier", { hasText: "4821907" })).toBeVisible();
  await expect(receiptPeek.locator(".oc-identifier", { hasText: "9140233" })).toBeVisible();
  await expect(receiptPeek.getByRole("button", { name: "Copy GitHub account", exact: true })).toBeVisible();
  await expect(receiptPeek.getByRole("button", { name: "Copy review", exact: true })).toBeVisible();
  await expect(receiptPeek.getByText("1 (current)", { exact: true })).toBeVisible();
  await expect(receiptPeek.getByLabel("Recorded observations").getByText("Unreviewed commit deployed")).toBeVisible();
  await expect(receiptPeek.getByText(/Commit 9f8e7d6c5b4a3210 reached production/)).toBeVisible();
  await expect(receiptPeek.locator('time[datetime="2026-12-01T01:16:50Z"]')).toBeVisible();
  await expect(receiptPeek.getByText("github://example/dispatch-production-service/deployments/42")).toBeVisible();
  expect(liveCheckRequests).toEqual([]);
  expect(receiptRequests).toEqual([`/api/checks/check-12/review/revisions/${encodeURIComponent(pinnedDigest)}`]);

  await receiptPeek.getByRole("button", { name: "Close" }).click();
  await expect(receiptPeek).toHaveCount(0);
  await expect(inspectPinned).toBeFocused();

  // Open the second link and verify empty observations state + Escape focus return.
  const emptyObsRow = links.getByRole("listitem").filter({ hasText: emptyObsCheck.title });
  const inspectEmpty = emptyObsRow.getByRole("button", { name: "Inspect receipt" });
  await inspectEmpty.click();
  await expect(receiptPeek).toBeVisible();
  await expect(receiptPeek.getByText(emptyObsCheck.title, { exact: true }).first()).toBeVisible();
  await expect(receiptPeek.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(receiptPeek.getByText("No observations were recorded for this check.")).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(receiptPeek).toHaveCount(0);
  await expect(inspectEmpty).toBeFocused();
});

test("keeps pinned snapshot after live check changes and shows historic control revision after control edit", async ({ page }) => {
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

  await showLinks(page, currentControl);

  await page.getByRole("button", { name: "Edit control" }).click();
  const editForm = page.getByRole("dialog", { name: "Edit control" });
  await editForm.getByLabel("Objective").fill("Capture an independent review and release ticket before deployment.");
  await editForm.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText(/^Revision 2\b/)).toBeVisible();

  const updatedLinks = page.getByRole("region", { name: "Linked checks" });
  const historicRow = updatedLinks.getByRole("listitem").filter({ hasText: pinnedCheck.title });
  await expect(historicRow.getByText("Revision 1 (current 2)")).toBeVisible();

  const historicTrigger = historicRow.getByRole("button", { name: "Inspect receipt" });
  await historicTrigger.click();
  const historicReceipt = page.getByRole("dialog", { name: "Pinned evidence receipt", exact: true });
  await expect(historicReceipt).toBeVisible();
  await expect(historicReceipt.getByText("Pinned to historic control revision 1. Current control is revision 2.")).toBeVisible();
  await expect(historicReceipt.getByText("Historic control revision (current revision 2)")).toBeVisible();
  await expect(historicReceipt.getByText("Failed", { exact: true })).toBeVisible();
  await expect(historicReceipt.getByText("Passed", { exact: true })).toHaveCount(0);
  await expect(historicReceipt.getByText("Later live approval")).toHaveCount(0);
  await expect(historicReceipt.getByText(truncateMiddle(pinnedDigest))).toBeVisible();
  expect(liveCheckRequests).toEqual([]);
  expect(requestedReceiptDigests).toEqual([pinnedDigest]);

  await historicReceipt.getByRole("button", { name: "Close" }).click();
  await expect(historicReceipt).toHaveCount(0);
  await expect(historicTrigger).toBeFocused();
});

test("preserves historic control context when opened from an older control revision URL", async ({ page }) => {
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
  const links = page.getByRole("region", { name: "Linked checks" });
  const trigger = links.getByRole("button", { name: "Inspect receipt" });
  await trigger.click();

  const receiptPeek = page.getByRole("dialog", { name: "Pinned evidence receipt", exact: true });
  await expect(receiptPeek).toBeVisible();
  await expect(
    receiptPeek.getByText("Pinned to historic control revision 1 (opened from historic control revision 1; current control is revision 2)."),
  ).toBeVisible();
  await expect(
    receiptPeek.getByText("Historic control revision (opened from revision 1; current revision 2)"),
  ).toBeVisible();

  await receiptPeek.getByRole("button", { name: "Close" }).click();
  await expect(receiptPeek).toHaveCount(0);
  await expect(trigger).toBeFocused();
});

test("handles 404 retry and close and rejects tampered or mismatched receipt payloads", async ({ page }) => {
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

  const links = await showLinks(page);
  const listItems = links.getByRole("listitem");
  const firstRow = listItems.nth(0);
  const tamperedRow = listItems.nth(1);
  const mismatchRow = listItems.nth(2);

  const firstTrigger = firstRow.getByRole("button", { name: "Inspect receipt" });
  await firstTrigger.click();
  const receiptPeek = page.getByRole("dialog", { name: "Pinned evidence receipt", exact: true });
  await expect(receiptPeek.getByRole("alert")).toContainText("Pinned evidence receipt unavailable");
  await expect(receiptPeek.getByText(validCheck.rule)).toHaveCount(0);

  await receiptPeek.getByRole("button", { name: "Close" }).click();
  await expect(receiptPeek).toHaveCount(0);
  await expect(firstTrigger).toBeFocused();

  await firstTrigger.click();
  await expect(receiptPeek.getByRole("alert")).toContainText("Pinned evidence receipt unavailable");
  validMode = "ok";
  await receiptPeek.getByRole("button", { name: "Retry" }).click();
  await expect(receiptPeek.getByText(validCheck.title, { exact: true }).first()).toBeVisible();
  await expect(receiptPeek.getByText("Missing deployment approval")).toBeVisible();
  await receiptPeek.getByRole("button", { name: "Close" }).click();

  await tamperedRow.getByRole("button", { name: "Inspect receipt" }).click();
  await expect(receiptPeek.getByRole("alert")).toContainText("Pinned evidence receipt could not be verified");
  await expect(receiptPeek.getByText(validCheck.rule)).toHaveCount(0);
  await receiptPeek.getByRole("button", { name: "Close" }).click();

  await mismatchRow.getByRole("button", { name: "Inspect receipt" }).click();
  await expect(receiptPeek.getByRole("alert")).toContainText("Pinned evidence receipt could not be verified");
  await expect(receiptPeek.getByText("Passed", { exact: true })).toHaveCount(0);
  await expect(receiptPeek.getByText(validCheck.rule)).toHaveCount(0);

  await receiptPeek.getByRole("button", { name: "Close" }).click();
  await expect(mismatchRow.getByRole("button", { name: "Inspect receipt" })).toBeFocused();
});

test("cancels stale receipt loads on close or control switch and enforces 401/403 access errors", async ({ page }) => {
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
    const links = await showLinks(page);
    const firstRow = links.getByRole("listitem").nth(0);
    const secondRow = links.getByRole("listitem").nth(1);
    const firstTrigger = firstRow.getByRole("button", { name: "Inspect receipt" });

    const heldRequest = page.waitForRequest(`**/api/checks/check-12/review/revisions/${encodeURIComponent(validDigest)}`);
    await firstTrigger.click();
    await heldRequest;
    const receiptPeek = page.getByRole("dialog", { name: "Pinned evidence receipt", exact: true });
    await expect(receiptPeek.getByText("Loading pinned evidence receipt")).toBeVisible();

    const abortedOnClose = page.waitForEvent("requestfailed", (req) => req.url().includes(encodeURIComponent(validDigest)));
    await page.keyboard.press("Escape");
    await abortedOnClose;
    releaseHeld();

    await secondRow.getByRole("button", { name: "Inspect receipt" }).click();
    await expect(receiptPeek.getByText(secondCheck.title, { exact: true }).first()).toBeVisible();
    await expect(receiptPeek.getByText("Missing deployment approval")).toHaveCount(0);
    await page.keyboard.press("Escape");

    heldPromise = new Promise<void>((resolve) => { releaseHeld = resolve; });
    const heldControlSwitch = page.waitForRequest(`**/api/checks/check-12/review/revisions/${encodeURIComponent(validDigest)}`);
    await firstTrigger.click();
    await heldControlSwitch;
    const abortedOnControlChange = page.waitForEvent("requestfailed", (req) => req.url().includes(encodeURIComponent(validDigest)));
    await page.goto(`/controls/${otherControl.id}`);
    await abortedOnControlChange;
    releaseHeld();
    await expect(page.getByRole("dialog", { name: "Pinned evidence receipt" })).toHaveCount(0);

    const reloadedLinks = await showLinks(page, control);
    validMode = "403";
    await reloadedLinks.getByRole("listitem").nth(0).getByRole("button", { name: "Inspect receipt" }).click();
    await expect(reloadedLinks).toHaveCount(0);
    // The refusal reads the session again, and the session has ended.
    await expect(page.getByRole("heading", { name: "Sign in to view controls" })).toBeVisible();
  } finally {
    releaseHeld();
  }
});

test("linked checks page by number, and a page that fails offers Retry where the pager is", async ({ page }) => {
  await mockWorkspace(page);
  const older: Link = { ...priorLink, id: "1", checkId: "check-10", checkTitle: "October release review" };
  const reads: Array<string | null> = [];
  let olderFailures = 1;
  await page.route("**/api/controls/12/evidence-links*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before);
    if (!before) return route.fulfill({ json: { access: operator, links: [priorLink], nextBefore: priorLink.id } });
    if (olderFailures-- > 0) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({ json: { access: operator, links: [older], nextBefore: null } });
  });

  const links = await showLinks(page);
  await expect(links.getByText(priorLink.checkTitle)).toBeVisible();
  await expect(links.getByRole("button", { name: "Go to previous page" })).toBeDisabled();
  await links.getByRole("button", { name: "Go to next page" }).click();
  const failure = links.getByRole("alert").filter({ has: page.getByRole("button", { name: "Retry" }) });
  await expect(failure).toBeVisible();
  await expect(links.getByText(priorLink.checkTitle)).toBeVisible();
  await expect(links.getByRole("button", { name: "Go to next page" })).toBeVisible();

  await failure.getByRole("button", { name: "Retry" }).click();
  await expect(links.getByText(older.checkTitle)).toBeVisible();
  await expect(links.getByText(priorLink.checkTitle)).toHaveCount(0);
  await expect(failure).toHaveCount(0);
  await expect(links.getByRole("button", { name: "Go to next page" })).toBeDisabled();

  await links.getByRole("button", { name: "Go to previous page" }).click();
  await expect(links.getByText(priorLink.checkTitle)).toBeVisible();
  await expect(links.getByText(older.checkTitle)).toHaveCount(0);
  expect(reads).toEqual([null, priorLink.id, priorLink.id, null]);
});
