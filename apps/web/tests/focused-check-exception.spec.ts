import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";

const actor = { workspaceId: "focused-exception-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const evidence: Check = {
  bundleAvailable: true,
  checkedAt: "2026-12-01T10:11:12.123456Z",
  description: "Historical result retained when the exception was proposed.",
  id: "example.archived-failure",
  observations: [{ detail: "Retained observation before the later passing check.", id: "observation-original",
    label: "Approval missing", recordedAt: "2026-12-01T10:10:10Z", source: "GitHub snapshot" }],
  repository: "example/deployments",
  rule: "Require the reviewer’s approval · 〈original rule〉.",
  status: "failed",
  title: "Retained deployment failure",
};
const captureDigest = `sha256:${"b".repeat(64)}`;
function receiptDigest(check: Check) {
  return `sha256:${createHash("sha256").update("oc-check-revision-v1\0").update(JSON.stringify([actor.workspaceId, check, captureDigest])).digest("hex")}`;
}
const digest = receiptDigest(evidence);
const rawReceipt = { evidence, evidenceRevisionDigest: digest, captureDigest };
const proposal: components["schemas"]["CheckException"] = {
  id: "9007199254740995", checkId: evidence.id, ownerMemberId: "original-owner", reason: "Original approval exception rationale",
  owner: person("original-owner", "Rosa Diaz"), proposedBy: person(actor.memberId, "Sam Okoro"),
  expiresAt: "2026-12-20T02:00:00Z", proposedAt: "2026-12-02T02:00:00Z", proposedByMemberId: actor.memberId,
  state: "approved", decision: { decision: "approved", reason: "Independent evidence decision", decidedByMemberId: "scope-reviewer",
    decidedBy: person("scope-reviewer", "Ivy Chen"), decidedAt: "2026-12-02T04:00:00Z" },
  compensatingControl: { controlId: "81", controlRevision: 2, controlTitle: "Temporary deployment safeguard" },
};
const exceptionBody = { access: actor, checkId: evidence.id, evidenceRevisionDigest: digest, eligible: false, exception: proposal };
const path = `/?${new URLSearchParams({ view: "evidence", check: evidence.id, revision: digest, exception: proposal.id })}`;
const href = `/evidence?${new URLSearchParams({ check: evidence.id, revision: digest, exception: proposal.id })}`;
const exceptionPath = new RegExp(`/api/checks/${evidence.id.replaceAll(".", "\\.")}/exceptions\\?`);
const receiptPath = `**/api/checks/${evidence.id}/review/revisions/${encodeURIComponent(digest)}`;

async function workspace(page: Page, getAccess: () => WorkspaceAccess | undefined = () => actor) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: { access: getAccess(), total: 0, passed: 0, failed: 0,
    insufficientEvidence: 0, repositoryCount: 0, latestCheckedAt: null, recentChecks: [] } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/program/scope*", (route) => route.fulfill({ json: { access: getAccess(), entries: [], nextBefore: null } }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({ json: { access: getAccess(),
    scope: "mine", asOf: "2026-12-03", totalOverdue: 0, requests: [], nextAfter: null } }));
}

function focused(page: Page) {
  return page.getByRole("region", { name: "Exception evidence", exact: true });
}

function deferred() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => { release = resolve; });
  return { promise, release };
}

test("opens a workspace-bound retained Failed receipt from Overview without touching the checks list or current revision", async ({ page }) => {
  await workspace(page);
  const eager: string[] = [];
  const exact: string[] = [];
  page.on("request", (request) => {
    const pathname = new URL(request.url()).pathname;
    if (pathname === "/api/check-summaries" || pathname.endsWith("/review") || pathname.endsWith("/verify")) eager.push(pathname);
  });
  await page.route("**/api/workspace/readiness/exceptions?*", (route) => route.fulfill({ json: {
    access: actor, scope: "open", asOf: "2026-12-03T06:00:00Z", counts: { pending: 0, approved: 1, rejected: 0, expired: 0, lapsed: 0, undecidable: 0 },
    exceptions: [{ checkId: evidence.id, exceptionId: proposal.id, evidenceRevisionDigest: digest, checkTitle: evidence.title,
      ownerMemberId: proposal.ownerMemberId, owner: person(proposal.ownerMemberId, "Priya Shah"), ownerActive: true, expiresAt: proposal.expiresAt, pinnedCheckResult: "failed",
      state: "approved", recordedDecision: "approved", hasVerifiedRetest: false }], nextAfter: null,
  } }));
  await page.route(exceptionPath, (route) => {
    exact.push("proposal");
    expect(new URL(route.request().url()).searchParams.get("evidenceRevisionDigest")).toBe(digest);
    return route.fulfill({ json: exceptionBody });
  });
  await page.route(receiptPath, (route) => {
    exact.push("receipt");
    return route.fulfill({ json: { ...rawReceipt, evidence: { title: evidence.title, ...Object.fromEntries(Object.entries(evidence).reverse()) } } });
  });
  await page.goto("/");
  const readiness = page.getByRole("region", { name: "Exception readiness", exact: true });
  const link = readiness.getByRole("link", { name: evidence.title, exact: true });
  await expect(link).toHaveAttribute("href", href);
  await link.press("Enter");
  const entry = focused(page);
  await expect(entry.getByRole("heading", { name: "Exception evidence", exact: true })).toBeFocused();
  const snapshot = entry.getByRole("region", { name: "Historical evidence snapshot", exact: true });
  await expect(snapshot.getByText("Failed", { exact: true })).toBeVisible();
  await expect(snapshot).toContainText(evidence.rule);
  await expect(snapshot).toContainText(evidence.observations[0]!.detail);
  const governance = snapshot.getByRole("region", { name: "Historical exception governance", exact: true });
  await expect(governance).toContainText(proposal.reason);
  await expect(governance).toContainText("Temporary deployment safeguard");
  // The owner, proposer and decider are named; their member IDs are not shown.
  for (const name of ["Rosa Diaz", "Sam Okoro", "Ivy Chen"]) await expect(governance).toContainText(name);
  for (const id of ["original-owner", "scope-reviewer"]) await expect(governance).not.toContainText(id);
  await expect(governance.getByRole("button", { name: "Choose verified retest", exact: true })).toBeVisible();
  await expect(governance.getByRole("button", { name: /Propose exception|Record exception decision/ })).toHaveCount(0);
  expect(exact).toEqual(["proposal", "receipt"]);
  expect(eager).toEqual([]);
  await expect(entry.getByRole("link", { name: "Back to overview", exact: true })).toHaveAttribute("href", "/");
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("rejects a mismatched exact proposal or actor before asking for the receipt", async ({ page }) => {
  await workspace(page);
  let response = { ...exceptionBody, exception: { ...proposal, id: "9007199254740996", reason: "A different exception’s private rationale" } };
  await page.route(exceptionPath, (route) => route.fulfill({ json: response }));
  let reads = 0;
  await page.route(receiptPath, (route) => { reads += 1; return route.abort(); });
  await page.goto(path);
  const entry = focused(page);
  const unavailable = entry.getByRole("alert").filter({ hasText: "Exception evidence unavailable." });
  await expect(unavailable).toBeVisible();
  await expect(entry.getByText("A different exception’s private rationale", { exact: true })).toHaveCount(0);
  response = { ...response, exception: proposal, access: { ...actor, memberId: "wrong-operator" } };
  const scope = page.waitForResponse(exceptionPath);
  await entry.getByRole("button", { name: "Retry exception evidence", exact: true }).press("Enter");
  await scope;
  await expect(unavailable).toBeVisible();
  await expect(entry.getByText(proposal.reason, { exact: true })).toHaveCount(0);
  expect(reads).toBe(0);
});

test("suppresses a tampered retained receipt and also rejects a genuinely hashed nonfailed receipt", async ({ page }) => {
  await workspace(page);
  const passed = { ...evidence, status: "passed" as const };
  const passedDigest = receiptDigest(passed);
  const differentPath = `/?${new URLSearchParams({ view: "evidence", check: evidence.id, revision: passedDigest, exception: proposal.id })}`;
  await page.route(exceptionPath, (route) => route.fulfill({ json: { ...exceptionBody,
    evidenceRevisionDigest: new URL(route.request().url()).searchParams.get("evidenceRevisionDigest") } }));
  await page.route(receiptPath, (route) => route.fulfill({ json: { ...rawReceipt,
    evidence: { ...evidence, rule: "Tampered historical rule" } } }));
  await page.route(`**/api/checks/${evidence.id}/review/revisions/${encodeURIComponent(passedDigest)}`, (route) =>
    route.fulfill({ json: { evidence: passed, captureDigest, evidenceRevisionDigest: passedDigest } }));
  for (const route of [path, differentPath]) {
    await page.goto(route);
    const entry = focused(page);
    await expect(entry.getByRole("alert").filter({ hasText: "Exception evidence unavailable." })).toBeVisible();
    await expect(entry.getByText("Tampered historical rule", { exact: true })).toHaveCount(0);
    await expect(entry.getByText(proposal.reason, { exact: true })).toHaveCount(0);
    await expect(entry.getByRole("region", { name: "Historical evidence snapshot" })).toHaveCount(0);
  }
});

test("keeps malformed exact links and a direct reviewer request outside receipt and catalogue readers", async ({ page }) => {
  let access: WorkspaceAccess = actor;
  await workspace(page, () => access);
  const calls: string[] = [];
  page.on("request", (request) => {
    const pathname = new URL(request.url()).pathname;
    if (pathname.startsWith("/api/check")) calls.push(pathname);
  });
  for (const route of [`${path}&check=second`, path.replace(encodeURIComponent(digest), "sha256%3Abad"), path.split("&exception=")[0]!]) {
    await page.goto(route);
    await expect(focused(page).getByRole("alert").filter({ hasText: "Exception evidence unavailable." })).toBeVisible();
  }
  access = { ...actor, role: "reviewer" };
  await page.goto(path);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(focused(page)).toHaveCount(0);
  expect(calls).toEqual([]);
});

test("retries the same immutable receipt and proposal after a temporary failure", async ({ page }) => {
  await workspace(page);
  let proposals = 0;
  let receipts = 0;
  await page.route(exceptionPath, (route) => {
    proposals += 1;
    return route.fulfill({ json: exceptionBody });
  });
  await page.route(receiptPath, (route) => ++receipts === 1 ? route.fulfill({ status: 503, json: { error: "unavailable" } })
    : route.fulfill({ json: rawReceipt }));
  await page.goto(path);
  const entry = focused(page);
  await expect(entry.getByRole("alert").filter({ hasText: "Could not load exception evidence." })).toBeVisible();
  await expect(entry.getByText(proposal.reason, { exact: true })).toHaveCount(0);
  await entry.getByRole("button", { name: "Retry exception evidence", exact: true }).press("Enter");
  await expect(entry.getByRole("heading", { name: "Exception evidence", exact: true })).toBeFocused();
  await expect(entry.getByText(proposal.reason, { exact: true })).toBeVisible();
  expect({ proposals, receipts }).toEqual({ proposals: 2, receipts: 2 });
});

test("ignores a late receipt denial after the operator leaves focused evidence", async ({ page }) => {
  await workspace(page);
  await page.route("**/api/workspace/readiness/exceptions?*", (route) => route.fulfill({ json: {
    access: actor, scope: "open", asOf: "2026-12-03T06:00:00Z", counts: { pending: 0, approved: 0, rejected: 0, expired: 0, lapsed: 0, undecidable: 0 }, exceptions: [], nextAfter: null,
  } }));
  await page.route(exceptionPath, (route) => route.fulfill({ json: exceptionBody }));
  const held = deferred();
  const settled = deferred();
  await page.route(receiptPath, async (route) => {
    await held.promise;
    try {
      await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    } catch {
      // Leaving the view aborted its archived receipt read.
    } finally {
      settled.release();
    }
  });
  const read = page.waitForRequest(receiptPath);
  try {
    await page.goto(path);
    await read;
    await focused(page).getByRole("link", { name: "Back to overview", exact: true }).press("Enter");
    await expect(page.getByRole("heading", { name: "Overview", level: 1, exact: true })).toBeVisible();
  } finally {
    held.release();
    await settled.promise;
  }
  await expect(page.getByRole("heading", { name: "Overview", level: 1, exact: true })).toBeVisible();
  await expect(focused(page)).toHaveCount(0);
  await expect(page.getByRole("heading", { name: /^Sign in/ })).toHaveCount(0);
});
