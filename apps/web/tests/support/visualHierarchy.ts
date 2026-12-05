/**
 * The acceptance metrics of the visual hierarchy rules (DESIGN.md 4.1, 4.2 and 4.4), measured on the rendered page,
 * and a Northwind operator workspace to measure them in.
 */
import { expect, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../../src/api";
import type { Control } from "../../src/controls/transport";
import type { MyWork } from "../../src/my-work/transport";
import { routeChecks } from "./checkRoutes";
import { person } from "./people";

/**
 * The written type scale of DESIGN.md 4.2, as Astryx's own text tokens. The spec resolves each token in the page, so
 * the allowed sizes follow the theme rather than numbers copied here.
 */
const TYPE_SCALE_TOKENS = [
  "--text-heading-1-size",
  "--text-heading-2-size",
  "--text-heading-3-size",
  "--text-body-size",
  "--text-supporting-size",
] as const;

/** DESIGN.md 4.4: one touch-target rule on this spacing token. */
const TOUCH_TARGET_TOKEN = "--spacing-11";

/** DESIGN.md 4.8: below this width actions are laid out for touch. */
const TOUCH_LAYOUT_MAX_WIDTH = 640;

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };

const checks: Check[] = [
  {
    id: "chk-failed-104",
    title: "Change approval for release 4.2",
    description: "An independent reviewer approves the final pull request head.",
    repository: "northwind/payments",
    checkedAt: "2026-12-03T09:20:00Z",
    status: "failed",
    rule: "An independent reviewer approves the final head.",
    observations: [],
  },
  {
    id: "chk-insufficient-103",
    title: "Branch protection on main",
    description: "Required status checks before merge.",
    repository: "northwind/ledger",
    checkedAt: "2026-12-03T09:10:00Z",
    status: "insufficient_evidence",
    rule: "Status checks are required before merge.",
    observations: [],
  },
  {
    id: "chk-passed-102",
    title: "Change approval for release 4.1",
    description: "An independent reviewer approves the final pull request head.",
    repository: "northwind/payments",
    checkedAt: "2026-12-02T16:00:00Z",
    status: "passed",
    rule: "An independent reviewer approves the final head.",
    observations: [],
  },
];

const overview: Overview = {
  access: operator,
  total: checks.length,
  passed: 1,
  failed: 1,
  insufficientEvidence: 1,
  tenantCount: 0,
  repositoryCount: 2,
  latestCheckedAt: checks[0]!.checkedAt,
  recentChecks: checks.map(({ id, title, repository, checkedAt, status }) => ({ id, title, repository, checkedAt, status })),
};

const emptyGroup = { total: 0, items: [], nextCursor: null };
const failedCheck = checks[0]!;
/** The operator's queue: one failed check and one overdue evidence request. */
const myWork: MyWork = {
  access: operator,
  asOf: "2026-12-03T09:15:00Z",
  dueSoonDays: 7,
  asked: ["control_review", "evidence_request", "remediation_task", "expired_exception", "vendor_review", "vendor_certificate", "failed_check", "insufficient_evidence", "policy_approval", "control_owner", "risk_owner", "connector_attention"],
  groups: {
    overdue: {
      total: 1,
      nextCursor: null,
      items: [{
        kind: "evidence_request", primaryAction: "upload_evidence", id: "301", parentId: "14", revision: null, checkId: null,
        evidenceRevisionDigest: null, title: "Upload the approved change record", detail: null, dueOn: "2026-11-28",
        waitingSince: null, count: 1,
      }],
    },
    dueSoon: emptyGroup,
    upcoming: emptyGroup,
    waiting: {
      total: 1,
      nextCursor: null,
      items: [{
        kind: "failed_check", primaryAction: "open_check", id: failedCheck.id, parentId: null, revision: null,
        checkId: failedCheck.id, evidenceRevisionDigest: null, title: failedCheck.title, detail: failedCheck.repository,
        dueOn: null, waitingSince: "2026-12-03", count: 1,
      }],
    },
    noDate: emptyGroup,
  },
};

function control(id: string, title: string, owner: [string, string], nextReviewOn: string): Control {
  return {
    id,
    title,
    objective: "Record an independent review before production changes are released.",
    scope: "Production repositories",
    ownerMemberId: owner[0],
    ownerActive: true,
    owner: person(owner[0], owner[1]),
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn,
    createdByMemberId: operator.memberId,
    createdAt: "2026-12-02T12:00:00Z",
    revision: 1,
    revisedByMemberId: operator.memberId,
    revisedAt: "2026-12-02T12:00:00Z",
  };
}

const controls: Control[] = [
  control("14", "Approve production releases", ["priya-shah", "Priya Shah"], "2027-02-12"),
  control("13", "Review privileged access", ["daniel-okafor", "Daniel Okafor"], "2027-01-20"),
  control("12", "Rotate service credentials", ["lena-fischer", "Lena Fischer"], "2027-03-01"),
];

export async function mockWorkspace(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overview }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: myWork }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access: operator, packs: [] } }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access: operator, scope: "mine", asOf: "2026-12-03", totalOverdue: 0, requests: [], nextAfter: null },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      configured: false,
      repository: null,
      scopeStatus: "not_configured",
      lastVerifiedAt: null,
      asOf: "2026-12-03T09:00:00Z",
      coverage: null,
      cadence: null,
      freshness: "unknown",
    },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      configured: false,
      requiresScopeRefresh: false,
      schedule: null,
      runs: [],
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({
    json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [], nextBefore: null },
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls, nextBefore: null },
  }));
}

type Metrics = { fontSizes: string[]; frameCount: number; nestedFrames: string[]; smallTargets: string[] };

/**
 * Reads what the eye gets from the rendered page: the font sizes of visible text outside the type scale, every frame
 * (an element bordered on all four sides) that sits inside another frame, and every visible control smaller than the
 * touch target. Controls are never counted as frames: a text field inside a section is not a second frame.
 */
async function measure(page: Page): Promise<Metrics> {
  return page.evaluate(({ scaleTokens, targetToken }) => {
    const root = getComputedStyle(document.documentElement);
    const probe = document.createElement("div");
    document.body.append(probe);
    const px = (value: string) => {
      probe.style.fontSize = value;
      return Number.parseFloat(getComputedStyle(probe).fontSize);
    };
    const scale = new Set(scaleTokens.map((token) => px(root.getPropertyValue(token).trim())));
    probe.style.fontSize = "";
    probe.style.inlineSize = root.getPropertyValue(targetToken).trim();
    const target = probe.getBoundingClientRect().width;
    probe.remove();

    const control = [
      "a[href]", "button", "input:not([type=hidden])", "select", "textarea", "summary",
      "[role=button]", "[role=link]", "[role=tab]", "[role=checkbox]", "[role=switch]", "[role=radio]",
      "[role=combobox]", "[role=menuitem]",
    ].join(",");
    /** Drawn on screen: not empty, not clipped away as screen-reader-only text, not hidden. */
    const visible = (element: Element) => {
      const rect = element.getBoundingClientRect();
      if (rect.width <= 1 || rect.height <= 1) return false;
      if (element.closest("[inert]")) return false;
      for (let node: Element | null = element; node; node = node.parentElement) {
        const style = getComputedStyle(node);
        if (style.visibility === "hidden" || style.opacity === "0") return false;
        if (style.clipPath.startsWith("inset(50%") || style.clip === "rect(0px, 0px, 0px, 0px)") return false;
      }
      return true;
    };
    const describe = (element: Element) => {
      const name = element.getAttribute("aria-label") ?? element.textContent?.trim().replace(/\s+/g, " ").slice(0, 40);
      return `${element.tagName.toLowerCase()}${element.className && typeof element.className === "string" ? `.${element.className.trim().split(/\s+/).slice(0, 2).join(".")}` : ""} "${name ?? ""}"`;
    };

    const fontSizes = new Set<string>();
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const parent = node.parentElement;
      if (!parent || !node.textContent?.trim() || parent.closest("svg, script, style") || !visible(parent)) continue;
      const size = Number.parseFloat(getComputedStyle(parent).fontSize);
      if (!scale.has(size)) fontSizes.add(`${size}px ${describe(parent)}`);
    }

    const isFrame = (element: Element) => {
      if (element.matches(control) || element.closest(control) || !visible(element)) return false;
      const style = getComputedStyle(element);
      return (["Top", "Right", "Bottom", "Left"] as const).every((side) =>
        style[`border${side}Style`] !== "none"
        && Number.parseFloat(style[`border${side}Width`]) > 0
        && !/rgba\([^)]*,\s*0\)$|transparent/.test(style[`border${side}Color`]));
    };
    const frames = Array.from(document.body.querySelectorAll("*")).filter(isFrame);
    const nestedFrames = frames
      .filter((frame) => frames.some((outer) => outer !== frame && outer.contains(frame)))
      .map(describe);

    const smallTargets = Array.from(document.body.querySelectorAll(control))
      .filter((element) => visible(element) && !element.closest("[aria-hidden=true], [role=tooltip]"))
      .filter((element) => !element.closest("p"))
      .filter((element) => {
        const rect = element.getBoundingClientRect();
        return rect.width < target - 0.5 || rect.height < target - 0.5;
      })
      .map((element) => {
        const rect = element.getBoundingClientRect();
        return `${Math.round(rect.width)}x${Math.round(rect.height)} ${describe(element)}`;
      });

    return { fontSizes: [...fontSizes], frameCount: frames.length, nestedFrames, smallTargets };
  }, { scaleTokens: [...TYPE_SCALE_TOKENS], targetToken: TOUCH_TARGET_TOKEN });
}

export async function expectHierarchy(page: Page, { framed = true } = {}) {
  const metrics = await measure(page);
  if (framed) expect(metrics.frameCount, "the regions' own frames are measured").toBeGreaterThan(0);
  const touchLayout = (page.viewportSize()?.width ?? 1440) < TOUCH_LAYOUT_MAX_WIDTH;
  expect.soft(metrics.fontSizes, "text outside the written type scale").toEqual([]);
  expect.soft(metrics.nestedFrames, "frames inside frames").toEqual([]);
  if (touchLayout) expect.soft(metrics.smallTargets, "controls under the touch target").toEqual([]);
}

export async function expectNavigationHierarchy(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) return;
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Navigation", exact: true })).toBeVisible();
  await expectHierarchy(page, { framed: false });
  await page.keyboard.press("Escape");
}

