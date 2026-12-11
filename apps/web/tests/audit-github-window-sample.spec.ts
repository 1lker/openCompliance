import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { CollectionWindow, SampleCheck, WindowSample } from "../src/audit-engagements/githubWindowTransport";
import type { CreateAuditEngagement } from "../src/audit-engagements/types";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { notifications } from "./support/toast";
import { chooseAuditType } from "./support/engagementAssurance";
import { checkCandidate, routeEvidenceCandidates, showTrayItems, trayCount } from "./support/engagementPicker";

const operator = { workspaceId: "sample-fixture", memberId: "operator", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { ...operator, memberId: "reviewer", role: "reviewer" } satisfies WorkspaceAccess;
const engagement: components["schemas"]["AuditEngagement"] = {
  id: "window-audit", title: "Review the sampled changes", workspaceId: operator.workspaceId,
  ...releasedTeam, createdByMemberId: operator.memberId, createdBy: person(operator.memberId, "Priya Shah"),
  periodFrom: "2026-10-01", periodUntil: "2026-11-01", periodState: "ended", createdAt: "2026-11-02T12:30:00Z",
};
const check: Check = {
  id: "check-41", title: "Production check 41", repository: "fixture/production", status: "failed",
  description: "Verify production approval.", rule: "An independent reviewer approves before merge.",
  checkedAt: "2026-10-12T13:11:12Z", observations: [],
};
const second = { ...check, id: "check-42", title: "Production check 42", status: "passed" } satisfies Check;
const digest = `sha256:${"a".repeat(64)}`;
const secondDigest = `sha256:${"b".repeat(64)}`;
const maxGitHubId = "18446744073709551615";
const legacy: SampleCheck = { kind: "check", checkId: check.id, evidenceRevisionDigest: digest };
const sampled: SampleCheck = { kind: "check", checkId: second.id, evidenceRevisionDigest: secondDigest };
/** The engagement detail names each pinned check by its title; the create request never sends it. */
const pinnedLegacy = { ...legacy, title: check.title };
const pinnedSampled = { ...sampled, title: second.title };
const window: CollectionWindow = {
  collectionRunId: "18", installationId: maxGitHubId, repositoryId: maxGitHubId, windowFrom: "2026-10-12T00:00:00Z",
  windowUntil: "2026-10-13T00:00:00Z", recordedAt: "2026-10-14T12:00:00Z", populationCount: 2, sourceCoverage: "complete",
};
const outOfPeriod = { ...window, collectionRunId: "19", windowUntil: "2026-11-01T00:00:00.000001Z", populationCount: 0 };
const zero = { ...window, collectionRunId: "17", populationCount: 0 };
const candidates = [{ checkId: check.id, pullRequest: "41" }, { checkId: second.id, pullRequest: maxGitHubId }];
const selectedSample: WindowSample = { window, samples: [{ checkId: check.id, evidenceRevisionDigest: digest }] };
const auditsPath = "**/api/audit-engagements";
const detailPath = "**/api/audit-engagements/window-audit";
const cataloguePath = /\/api\/audit-engagements\/github-windows(?:\?|$)/;
const windowPath = /\/api\/audit-engagements\/github-windows\/(17|18|19)$/;
const attachPath = "**/api/audit-engagements/window-audit/github-window-sample";

async function mockWorkspace(page: Page, access: WorkspaceAccess, checks: Check[] = [check, second]) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks } }));
  await routeEvidenceCandidates(page, access, checks.map(checkCandidate));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { access, findings: [], nextAfter: null } }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access, memberIds: [reviewer.memberId], nextAfter: null } }));
  await page.route("**/api/audit-engagements/window-audit/feedback*", (route) =>
    route.fulfill({ json: { access, entries: [], nextBefore: null } }));
}

async function formFor(page: Page) {
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await form.getByLabel("Engagement title").fill(engagement.title);
  await chooseAuditType(page);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await form.getByLabel("Audit period end").fill(engagement.periodUntil);
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  return form;
}

async function reviewWindow(form: Locator, id: string) {
  await form.getByRole("button", { name: `Review collection window ${id}`, exact: true }).click();
  return form.getByRole("region", { name: "Collection window preview", exact: true });
}

function review(evidence: Check): ReviewResponse {
  return {
    ...operator, checkId: evidence.id, evidenceRevisionDigest: evidence.id === check.id ? digest : secondDigest, evidence,
    disposition: "pending_review", currentDisposition: null, dispositionHistory: [], followUps: [],
  };
}

test("manually samples exact checks, deduplicates existing pins, and releases sample-only pins before create", { tag: "@narrow" }, async ({ page }) => {
  await mockWorkspace(page, operator);
  const writes: CreateAuditEngagement[] = [];
  const catalogueCursors: Array<string | null> = [];
  const resolved: string[] = [];
  let created = false;
  await page.route(auditsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, engagements: created ? [engagement] : [], nextAfter: null } });
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    created = true;
    return route.fulfill({ status: 201, json: engagement });
  });
  await page.route(detailPath, (route) => route.fulfill({ json: {
    access: operator, engagement, selections: [pinnedLegacy, pinnedSampled], githubWindowSample: {
      window, samples: [{ checkId: second.id, evidenceRevisionDigest: secondDigest }],
    },
  } }));
  await page.route(cataloguePath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    catalogueCursors.push(before);
    return route.fulfill({ json: { access: operator, windows: before ? [window] : [outOfPeriod], nextBefore: before ? null : "19" } });
  });
  await page.route(windowPath, (route) => {
    const id = new URL(route.request().url()).pathname.split("/").at(-1);
    return route.fulfill({ json: { access: operator, window: id === "19" ? outOfPeriod : window, candidates: id === "19" ? [] : candidates } });
  });
  await page.route(/\/api\/checks\/check-(41|42)\/review$/, (route) => {
    const evidence = route.request().url().includes(check.id) ? check : second;
    resolved.push(evidence.id);
    return route.fulfill({ json: review(evidence) });
  });
  const form = await formFor(page);
  expect(catalogueCursors).toEqual([]);
  await form.getByRole("checkbox", { name: check.title, exact: true }).check();
  await expect(trayCount(form)).toHaveText("1 of 50 selected");
  const picker = form.getByRole("region", { name: "GitHub collection window", exact: true });
  await picker.getByRole("button", { name: "Choose collection window" }).click();
  const stale = await reviewWindow(picker, "19");
  await expect(stale).toContainText("The complete window must fit");
  await expect(stale.getByRole("button", { name: "Pin window sample" })).toBeDisabled();
  await picker.getByRole("button", { name: "Load older collection windows" }).click();
  const preview = await reviewWindow(picker, "18");
  const pin = preview.getByRole("button", { name: "Pin window sample" });
  await expect(pin).toBeDisabled();
  await preview.getByRole("button", { name: "Select PR #41", exact: true }).click();
  await expect(preview.getByRole("button", { name: "Remove PR #41", exact: true })).toBeVisible();
  await preview.getByRole("button", { name: `Select PR #${maxGitHubId}`, exact: true }).click();
  await expect(preview.getByRole("button", { name: `Remove PR #${maxGitHubId}`, exact: true })).toBeVisible();
  await expect(page.getByText(/sha256:/)).toHaveCount(0);
  await pin.press("Enter");
  await expect(trayCount(form)).toHaveText("3 of 50 selected");
  const remove = picker.getByRole("button", { name: "Remove window sample" });
  await expect(remove).toBeFocused();
  await remove.press("Enter");
  await expect(trayCount(form)).toHaveText("1 of 50 selected");
  await expect(form.getByText(secondDigest, { exact: true })).toHaveCount(0);
  await expect(form.getByText(/sha256:/)).toHaveCount(0);
  await picker.getByRole("button", { name: "Choose collection window" }).click();
  await picker.getByRole("button", { name: "Load older collection windows" }).click();
  await reviewWindow(picker, "18");
  await preview.getByRole("button", { name: `Select PR #${maxGitHubId}`, exact: true }).click();
  await pin.click();
  await expect(trayCount(form)).toHaveText("3 of 50 selected");
  await showTrayItems(form);
  const selectedItems = form.getByLabel("Selected items", { exact: true }).getByRole("listitem");
  await expect(selectedItems).toHaveCount(3);
  const windowChip = selectedItems.filter({ hasText: "GitHub collection window" });
  await expect(windowChip).toHaveCount(1);
  await expect(windowChip.getByRole("button")).toBeVisible();
  const create = form.getByRole("button", { name: "Create engagement" });
  await create.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not create the audit engagement" })).toBeVisible();
  await create.click();
  await page.getByRole("region", { name: "Overview", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();
  const pinned = page.getByRole("region", { name: "Pinned GitHub collection window" });
  await expect(pinned).toContainText("Source coverage");
  await expect(pinned).toContainText("Complete");
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[0]?.selections).toEqual([legacy, sampled]);
  expect(writes[0]?.githubWindowSample).toEqual({ collectionRunId: "18", samples: [{ checkId: second.id, evidenceRevisionDigest: secondDigest }] });
  expect(resolved).toEqual([check.id, check.id, second.id, second.id]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("a completed zero-population window can stand alone", async ({ page }) => {
  await mockWorkspace(page, operator, []);
  let writes: CreateAuditEngagement | undefined;
  await page.route(auditsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, engagements: writes ? [engagement] : [], nextAfter: null } });
    writes = route.request().postDataJSON();
    return route.fulfill({ status: 201, json: engagement });
  });
  await page.route(detailPath, (route) => route.fulfill({ json: {
    access: operator, engagement, selections: [], githubWindowSample: { window: zero, samples: [] },
  } }));
  await page.route(cataloguePath, (route) => route.fulfill({ json: { access: operator, windows: [zero], nextBefore: null } }));
  await page.route(windowPath, (route) => route.fulfill({ json: { access: operator, window: zero, candidates: [] } }));

  const form = await formFor(page);
  const picker = form.getByRole("region", { name: "GitHub collection window", exact: true });
  await picker.getByRole("button", { name: "Choose collection window" }).click();
  const preview = await reviewWindow(picker, "17");
  await expect(preview).toBeVisible();
  await expect(preview.getByRole("list", { name: "Window sample candidates" })).toHaveCount(0);
  await preview.getByRole("button", { name: "Pin window sample" }).click();
  await form.getByRole("button", { name: "Create engagement" }).click();
  await page.getByRole("region", { name: "Overview", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();
  await expect(page.getByRole("region", { name: "Pinned GitHub collection window" })).toBeVisible();
  expect(writes?.selections).toEqual([]);
  expect(writes?.githubWindowSample).toEqual({ collectionRunId: "17", samples: [] });
  // Nothing else is selected: the section holds only the operator's action to add evidence.
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: /^Selected evidence/ }).click();
  const selectedEvidence = page.getByRole("region", { name: "Selected evidence (0)", exact: true });
  await expect(selectedEvidence.getByRole("button", { name: "Add evidence", exact: true })).toBeVisible();
  await expect(selectedEvidence.getByRole("button")).toHaveCount(1);
});

test("a Type 1 pins a window that starts before its as-of day and its detail reads the saved sample", async ({ page }) => {
  await mockWorkspace(page, operator, []);
  const asOf = { ...engagement, assuranceType: "soc2_type1", asOfOn: "2026-10-12", periodFrom: "2026-10-12", periodUntil: "2026-10-13" } satisfies typeof engagement;
  const early = { ...zero, collectionRunId: "17", windowFrom: "2026-10-01T00:00:00Z", windowUntil: "2026-10-13T00:00:00Z" };
  let writes: CreateAuditEngagement | undefined;
  await page.route(auditsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, engagements: writes ? [asOf] : [], nextAfter: null } });
    writes = route.request().postDataJSON();
    return route.fulfill({ status: 201, json: asOf });
  });
  await page.route(detailPath, (route) => route.fulfill({ json: {
    access: operator, engagement: asOf, selections: [], githubWindowSample: { window: early, samples: [] },
  } }));
  await page.route(cataloguePath, (route) => route.fulfill({ json: { access: operator, windows: [early], nextBefore: null } }));
  await page.route(windowPath, (route) => route.fulfill({ json: { access: operator, window: early, candidates: [] } }));

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await form.getByLabel("Engagement title").fill(asOf.title);
  await chooseAuditType(page, "SOC 2 Type 1");
  await form.getByLabel("As of", { exact: true }).fill(asOf.asOfOn);
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  const picker = form.getByRole("region", { name: "GitHub collection window", exact: true });
  await picker.getByRole("button", { name: "Choose collection window" }).click();
  const preview = await reviewWindow(picker, "17");
  await preview.getByRole("button", { name: "Pin window sample" }).click();
  await form.getByRole("button", { name: "Create engagement" }).click();
  await page.getByRole("region", { name: "Overview", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();
  await expect(page.getByRole("region", { name: "Pinned GitHub collection window" })).toBeVisible();
  expect(writes?.asOfOn).toBe("2026-10-12");
  expect(writes?.githubWindowSample).toEqual({ collectionRunId: "17", samples: [] });
});

test("an operator attaches only an already-pinned exact receipt and can retry a transient failure", { tag: "@narrow" }, async ({ page }) => {
  await mockWorkspace(page, operator);
  await page.route(auditsPath, (route) => route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  await page.route(detailPath, (route) => route.fulfill({ json: { access: operator, engagement, selections: [pinnedLegacy] } }));
  let reviewReads = 0;
  await page.route("**/api/checks/check-41/review", (route) => { reviewReads += 1; return route.abort(); });
  await page.route("**/api/audit-engagements/window-audit/checks/check-41/revisions/*", (route) =>
    route.fulfill({ json: { access: operator, evidenceRevisionDigest: digest, evidence: check, exception: null, coveredBy: null } }));
  await page.route(cataloguePath, (route) => route.fulfill({ json: { access: operator, windows: [window], nextBefore: null } }));
  await page.route(windowPath, (route) => route.fulfill({ json: { access: operator, window, candidates } }));
  const writes: unknown[] = [];
  await page.route(attachPath, (route) => {
    writes.push(route.request().postDataJSON());
    return writes.length === 1 ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ status: 200, json: { access: operator, githubWindowSample: selectedSample } });
  });
  await page.goto("/?view=engagements&engagement=window-audit&section=governance");
  const picker = page.getByRole("region", { name: "GitHub collection window", exact: true });
  await picker.getByRole("button", { name: "Attach collection window" }).click();
  const preview = await reviewWindow(picker, "18");
  await expect(preview.getByRole("button", { name: "Select PR #41", exact: true })).toBeVisible();
  await expect(preview.getByText(digest, { exact: true })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  await expect(preview.getByRole("button", { name: new RegExp(`^Select PR #${maxGitHubId}`) })).toHaveCount(0);
  await preview.getByRole("button", { name: /^Select PR #41/ }).click();
  const attach = preview.getByRole("button", { name: "Attach window sample" });
  await attach.click();
  await expect(picker.getByRole("alert").filter({ hasText: "Could not attach the window sample" })).toBeVisible();
  await attach.click();
  const pinned = page.getByRole("region", { name: "Pinned GitHub collection window" });
  await expect(notifications(page).getByText("Collection window sample attached.")).toBeVisible();
  await expect(pinned.getByText("Collection window sample attached.")).toHaveCount(0);
  await expect(pinned.getByRole("heading", { name: "Pinned GitHub collection window" })).toBeFocused();
  expect(reviewReads).toBe(0);
  expect(writes).toEqual(Array.from({ length: 2 }, () => ({
    workspaceId: operator.workspaceId, memberId: operator.memberId, collectionRunId: window.collectionRunId,
    samples: [{ checkId: check.id, evidenceRevisionDigest: digest }],
  })));
});

test("reviewer sees only saved population metadata and the selected exact evidence inspector", async ({ page }) => {
  await mockWorkspace(page, reviewer);
  await page.route(auditsPath, (route) => route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route(detailPath, (route) => route.fulfill({ json: { access: reviewer, engagement, selections: [pinnedLegacy], githubWindowSample: selectedSample } }));
  let catalogueCalls = 0;
  await page.route(/\/api\/audit-engagements\/github-windows/, (route) => { catalogueCalls += 1; return route.abort(); });
  const exactReceipts: string[] = [];
  let replyWithSelectedCheck = false;
  await page.route("**/api/audit-engagements/window-audit/checks/check-41/revisions/*", (route) => {
    exactReceipts.push(decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-1) ?? ""));
    return route.fulfill({ json: {
      access: reviewer, evidenceRevisionDigest: digest, evidence: replyWithSelectedCheck ? check : second, exception: null, coveredBy: null,
    } });
  });
  await page.goto("/?view=engagements&engagement=window-audit&section=governance");
  const pinned = page.getByRole("region", { name: "Pinned GitHub collection window" });
  await expect(pinned).toContainText("Complete");
  await expect(pinned).toContainText("Window end (exclusive)");
  await expect(pinned.getByText(`PR #${maxGitHubId}`, { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Attach collection window" })).toHaveCount(0);
  await pinned.getByRole("button", { name: `Inspect sample ${check.title}` }).press("Enter");
  const selected = page.getByRole("region", { name: "Selected evidence (1)", exact: true });
  await expect(selected.getByRole("heading", { name: "Selected evidence (1)", exact: true })).toBeFocused();
  const invalidEvidence = page.getByRole("alert").filter({ hasText: "Could not load pinned check evidence." });
  await expect(invalidEvidence).toBeVisible();
  await expect(page.getByRole("heading", { name: second.title })).toHaveCount(0);
  replyWithSelectedCheck = true;
  await page.locator(".astryx-banner").filter({ has: invalidEvidence }).getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("heading", { name: check.title })).toBeVisible();
  expect(exactReceipts.length).toBeGreaterThan(0);
  expect(exactReceipts.every((actual) => actual === digest)).toBe(true);
  expect(catalogueCalls).toBe(0);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("does not show or navigate to a shape-valid created engagement for a different workspace", async ({ page }) => {
  await mockWorkspace(page, operator, []);
  const foreign = { ...engagement, workspaceId: "other-workspace", title: "Another workspace’s audit" };
  let checkingScope = false;
  let detailReads = 0;
  await page.route("**/api/session", (route) => {
    if (checkingScope) return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    return route.fulfill({ json: operator });
  });
  await page.route(auditsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } });
    checkingScope = true;
    return route.fulfill({ status: 201, json: foreign });
  });
  await page.route(detailPath, (route) => { detailReads += 1; return route.abort(); });
  await page.route(cataloguePath, (route) => route.fulfill({ json: { access: operator, windows: [zero], nextBefore: null } }));
  await page.route(windowPath, (route) => route.fulfill({ json: { access: operator, window: zero, candidates: [] } }));

  const form = await formFor(page);
  await form.getByRole("button", { name: "Choose collection window" }).click();
  const preview = await reviewWindow(form, "17");
  await preview.getByRole("button", { name: "Pin window sample" }).click();
  const scopeProbe = page.waitForResponse((response) => response.url().endsWith("/api/session") && response.status() === 401);
  await form.getByRole("button", { name: "Create engagement" }).click();
  await scopeProbe;
  await expect(page.getByText(foreign.title)).toHaveCount(0);
  expect(new URL(page.url()).searchParams.has("engagement")).toBe(false);
  expect(detailReads).toBe(0);
});

test("discards a late candidate response after a different collection window is selected", async ({ page }) => {
  await mockWorkspace(page, operator, []);
  await page.route(auditsPath, (route) => route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }));
  await page.route(cataloguePath, (route) => route.fulfill({ json: { access: operator, windows: [window, zero], nextBefore: null } }));
  let release!: () => void;
  let finish!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(windowPath, async (route) => {
    if (route.request().url().endsWith("/17")) return route.fulfill({ json: { access: operator, window: zero, candidates: [] } });
    try {
      await held;
      await route.fulfill({ status: 403, json: { error: "permission_denied" } });
    } catch {
      // Selecting another window cancels the earlier read.
    } finally {
      finish();
    }
  });
  const form = await formFor(page);
  await form.getByRole("button", { name: "Choose collection window" }).click();
  const first = page.waitForRequest("**/api/audit-engagements/github-windows/18");
  try {
    await reviewWindow(form, "18");
    await first;
    const current = await reviewWindow(form, "17");
    await expect(current.getByRole("button", { name: "Pin window sample" })).toBeEnabled();
  } finally {
    release();
    await settled;
  }
  await expect(form).toBeVisible();
  await expect(form.getByRole("region", { name: "Collection window preview" }).getByRole("button", { name: "Pin window sample" })).toBeEnabled();
});

test("counts retained Prowler results toward the shared window selection limit", async ({ page }) => {
  await mockWorkspace(page, operator);
  await page.route(auditsPath, (route) => route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  const prowlerEvidence = Array.from({ length: 49 }, (_, index) => ({
    controlId: "7",
    evidence: {
      id: String(index + 1), controlRevision: 1, scannerVersion: "5.53.0", accountId: "111122223333",
      checkId: "s3_account_level_public_access_blocks", resourceId: "arn:aws:s3:us-east-1:111122223333:account",
      observedAt: "2026-10-15T12:00:00Z", sourceDigest: digest, reportedVerdict: "pass", reportedCoverage: "partial",
      freshnessAtImport: "recent", submittedByMemberId: operator.memberId, recordedAt: "2026-10-15T13:00:00Z",
    },
  }));
  await page.route(detailPath, (route) => route.fulfill({ json: {
    access: operator, engagement, selections: [pinnedLegacy], prowlerEvidence,
  } }));
  await page.goto("/?view=engagements&engagement=window-audit&section=evidence");
  await expect(page.getByRole("heading", { name: /^Selected evidence/ })).toBeVisible();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();
  await expect(page.getByRole("button", { name: "Attach collection window" })).toHaveCount(0);
});
