import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";

type Schemas = components["schemas"];
type Policy = Schemas["PolicySummary"];
type Required = Schemas["RequiredPolicy"];
type Standing = Schemas["PolicyStanding"];
type Requirement = Schemas["LinkedRequirement"];
type Need = Schemas["RequiredPolicyNeed"];
type Connector = Schemas["ConnectorInventoryItem"];
type Iso27001SoaHeader = Schemas["Iso27001SoaHeader"];
type Iso27001IsmsReadinessResponse = Schemas["Iso27001IsmsReadinessResponse"];
type PackSummary = Schemas["PackSummary"];

const actor = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;
const marcus = person(actor.memberId, "Marcus Lee");
const priya = person("priya-shah", "Priya Shah");

const soc2 = (identifier: string, title: string): Requirement =>
  ({ framework: "aicpa-soc2-security", edition: "2017", packName: "SOC 2 Security (Common Criteria)", identifier, title });
const need = ({ framework, edition, packName }: Requirement, value: Need["need"]): Need =>
  ({ framework, edition, packName, need: value });

const basePolicy: Policy = {
  id: "49",
  title: "Example change approval policy (synthetic)",
  currentRevision: 1,
  currentState: "in_force",
  latestPublishedRevision: 1,
  lastPublishedAt: "2026-11-02T09:12:21Z",
  createdAt: "2026-11-02T08:31:12Z",
  createdByMemberId: priya.id,
  createdBy: priya,
  ownerMemberId: priya.id,
  owner: priya,
  reviewIntervalMonths: 12,
  inForceRevision: 1,
  effectiveFrom: "2026-11-02",
  nextReviewOn: null,
  reviewDue: false,
  retiredAt: null,
};

const standing = (policy: Policy): Standing => ({
  policyId: policy.id,
  title: policy.title,
  state: policy.currentState,
  currentRevision: policy.currentRevision,
  inForceRevision: policy.inForceRevision,
  nextReviewOn: policy.nextReviewOn,
  reviewDue: policy.reviewDue,
});

// Many short words wrap right up to the column's content edge, leaving minimal slack against the next column.
const wrappingTitle =
  "Access to a key or a host or a file in a lab or a hub or a pod at any day or hour for a team in an org or a site";

async function openPolicies(page: Page, options: { wrapping?: boolean; policyTitle?: string } = {}) {
  const listPolicy = options.policyTitle ? { ...basePolicy, title: options.policyTitle } : basePolicy;
  const linkedPolicy = options.wrapping ? { ...basePolicy, title: wrappingTitle } : basePolicy;
  const required: Required[] = [
    {
      title: options.wrapping ? wrappingTitle : "Information security policy",
      needs: [need(soc2("CC5.3", ""), "expected_by_auditors")],
      controlId: "11",
      controlTitle: "Information security policy",
      controlRevision: 1,
      status: "in_force",
      requirements: [
        soc2("CC5.3", "Control activities"),
        soc2("CC2.2", "Internal communication"),
      ],
      policies: [
        {
          linkId: "5",
          linkedAt: "2026-12-01T10:00:00Z",
          linkedByMemberId: actor.memberId,
          linkedBy: marcus,
          policy: standing(linkedPolicy),
          acknowledgements: { assigned: 1, acknowledged: 0 },
        },
      ],
    },
    {
      title: "Incident response policy",
      needs: [need(soc2("CC7.3", ""), "expected_by_auditors")],
      controlId: "18",
      controlTitle: "Incident response plan",
      controlRevision: 1,
      status: "missing",
      requirements: [soc2("CC7.3", "Security event evaluation")],
      policies: [],
    },
  ];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, policies: [listPolicy], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required, notAdopted: [], nextAfter: null } }),
  );
  await page.route("**/api/starter-controls", (route) =>
    route.fulfill({
      json: {
        access: actor,
        version: 2,
        name: "Open Compliance starter controls",
        note: "Written by the Open Compliance project.",
        packs: [],
        entries: [],
        mappingUpdates: [],
      },
    }),
  );
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, packs: [], nextBefore: null } }),
  );
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: { access: actor, memberIds: [actor.memberId], nextAfter: null } }),
  );
  await page.goto("/policies");
}

type Spacing = { columns: number; closest: number | null; gap: number };

/**
 * The data columns the register shows, and the closest any column's text comes to the next column's text in one row.
 * A cell holding only a row checkbox is not text. `gap` is the design's room between columns, in pixels.
 */
function readSpacing(table: Locator): Promise<Spacing> {
  return table.evaluate((element) => {
    const probe = document.createElement("div");
    probe.style.inlineSize = "var(--spacing-8)";
    document.body.append(probe);
    const gap = probe.getBoundingClientRect().width;
    probe.remove();
    const visible = (node: Element) => node.getClientRects().length > 0;
    const isVisuallyHidden = (node: Node) => {
      let current = node.parentElement;
      while (current && current !== element) {
        const style = getComputedStyle(current);
        if (
          style.position === "absolute"
          && style.overflow === "hidden"
          && Number.parseFloat(style.width) <= 1
          && Number.parseFloat(style.height) <= 1
        ) {
          return true;
        }
        current = current.parentElement;
      }
      return false;
    };
    // A detail that wraps below a status badge leaves its "·" in a clipped slot before the line; it is not visible text.
    const isClippedSeparator = (node: Node, rect: DOMRect) => {
      const facts = node.parentElement?.closest(".oc-fact-mark")?.closest(".oc-status-facts, .oc-facts-line");
      return Boolean(facts && rect.right <= facts.getBoundingClientRect().left + 0.5);
    };
    const textEdges = (cell: Element) => {
      const range = document.createRange();
      let left = Infinity;
      let right = -Infinity;
      const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
      for (let text = walker.nextNode() as Text | null; text; text = walker.nextNode() as Text | null) {
        if (isVisuallyHidden(text)) continue;
        for (const word of text.data.matchAll(/\S+/g)) {
          range.setStart(text, word.index ?? 0);
          range.setEnd(text, (word.index ?? 0) + word[0].length);
          for (const rect of range.getClientRects()) {
            if (rect.width === 0 || isClippedSeparator(text, rect)) continue;
            left = Math.min(left, rect.left);
            right = Math.max(right, rect.right);
          }
        }
      }
      return Number.isFinite(left) ? { left, right } : null;
    };
    const isSelectionCell = (cell: Element) =>
      cell.classList.contains("oc-selection-cell")
      || Boolean(cell.querySelector('[role="checkbox"], input[type="checkbox"]') && !textEdges(cell));
    const firstRow = element.querySelector(":scope > tbody > tr");
    const columns = firstRow
      ? [...firstRow.children].filter((cell) => visible(cell) && !isSelectionCell(cell)).length
      : 0;
    let closest: number | null = null;
    for (const row of element.querySelectorAll(":scope > thead > tr, :scope > tbody > tr")) {
      let previous: { left: number; right: number } | null = null;
      for (const cell of [...row.children].filter((c) => visible(c) && !isSelectionCell(c))) {
        const edges = textEdges(cell);
        if (!edges) continue;
        if (previous) closest = Math.min(closest ?? Infinity, edges.left - previous.right);
        previous = edges;
      }
    }
    return { columns, closest: closest === null ? null : Math.round(closest * 10) / 10, gap };
  });
}

type PhraseReport = { columns: number; linesByPhrase: Record<string, number | null> };

/** Measures how many visual lines each phrase occupies inside the table's visible body cells. */
function measurePhrases(table: Locator, phrases: readonly string[]): Promise<PhraseReport> {
  return table.evaluate((element, wanted) => {
    const visible = (node: Element) => node.getClientRects().length > 0;
    const isSelectionCell = (cell: Element) =>
      cell.classList.contains("oc-selection-cell")
      || Boolean(cell.querySelector('[role="checkbox"], input[type="checkbox"]') && !(cell.textContent ?? "").trim());
    const firstRow = element.querySelector(":scope > tbody > tr");
    const columns = firstRow
      ? [...firstRow.children].filter((cell) => visible(cell) && !isSelectionCell(cell)).length
      : 0;
    const cells = [...element.querySelectorAll<HTMLElement>(":scope > tbody > tr > td")].filter(visible);
    const linesByPhrase: Record<string, number | null> = {};
    for (const phrase of wanted) {
      let found: number | null = null;
      for (const cell of cells) {
        const nodes: Array<{ node: Text; start: number; end: number }> = [];
        let full = "";
        const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
        for (let current = walker.nextNode() as Text | null; current; current = walker.nextNode() as Text | null) {
          const data = current.data;
          if (!data) continue;
          nodes.push({ node: current, start: full.length, end: full.length + data.length });
          full += data;
        }
        const offset = full.indexOf(phrase);
        if (offset < 0) continue;
        const phraseEnd = offset + phrase.length;
        const tops = new Set<number>();
        const range = document.createRange();
        for (const entry of nodes) {
          if (entry.end <= offset || entry.start >= phraseEnd) continue;
          const localStart = Math.max(0, offset - entry.start);
          const localEnd = Math.min(entry.node.data.length, phraseEnd - entry.start);
          range.setStart(entry.node, localStart);
          range.setEnd(entry.node, localEnd);
          for (const rect of range.getClientRects()) {
            if (rect.width > 0 && rect.height > 0) tops.add(Math.round(rect.top));
          }
        }
        found = tops.size;
        break;
      }
      linesByPhrase[phrase] = found;
    }
    return { columns, linesByPhrase };
  }, phrases);
}

type SeparatorAudit = {
  wrappedVisibleDots: number;
  unclippedWrappedStatusDots: number;
  lopsidedSingleLineDots: Array<{ leftGap: number; rightGap: number }>;
  singleLineBadgeDetails: number;
};

/**
 * Checks every middle-dot separator inside visible body cells: no visible "·" may start a wrapped line,
 * wrapped badge details must clip their `.oc-fact-mark` past the container edge, and single-line badge
 * details must centre "·" evenly between the badge and the detail text.
 */
function auditSeparators(table: Locator): Promise<SeparatorAudit> {
  return table.evaluate((element) => {
    const visible = (node: Element) => node.getClientRects().length > 0;
    const cells = [...element.querySelectorAll<HTMLElement>(":scope > tbody > tr > td")].filter(visible);
    const range = document.createRange();
    let wrappedVisibleDots = 0;
    let unclippedWrappedStatusDots = 0;
    const lopsidedSingleLineDots: Array<{ leftGap: number; rightGap: number }> = [];
    let singleLineBadgeDetails = 0;

    const isClippedDot = (parent: Element | null, cell: Element, dotRect: DOMRect) => {
      let factMark: Element | null = null;
      for (let el = parent; el && el !== cell; el = el.parentElement) {
        if (el.classList.contains("oc-fact-mark")) factMark = el;
        if (factMark && (el.classList.contains("oc-facts-line") || el.classList.contains("oc-status-facts"))) {
          return dotRect.right <= el.getBoundingClientRect().left + 0.5;
        }
      }
      return false;
    };

    for (const cell of cells) {
      const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
      let prevRect: DOMRect | null = null;
      for (let current = walker.nextNode() as Text | null; current; current = walker.nextNode() as Text | null) {
        const text = current.data;
        if (!text.trim()) continue;
        for (let i = 0; i < text.length; i += 1) {
          if (text[i] !== "·") continue;
          range.setStart(current, i);
          range.setEnd(current, i + 1);
          const dotRect = range.getBoundingClientRect();
          if (dotRect.width === 0 || dotRect.height === 0) continue;
          if (isClippedDot(current.parentElement, cell, dotRect)) continue;
          let beforeRect = prevRect;
          for (let j = i - 1; j >= 0; j -= 1) {
            if (!/\s/.test(text[j]!)) {
              range.setStart(current, j);
              range.setEnd(current, j + 1);
              beforeRect = range.getBoundingClientRect();
              break;
            }
          }
          if (beforeRect && beforeRect.width > 0 && beforeRect.height > 0 && dotRect.top >= beforeRect.bottom) {
            wrappedVisibleDots += 1;
          }
        }
        if (!current.parentElement?.closest(".oc-fact-mark")) {
          for (let i = text.length - 1; i >= 0; i -= 1) {
            if (!/\s/.test(text[i]!)) {
              range.setStart(current, i);
              range.setEnd(current, i + 1);
              const rect = range.getBoundingClientRect();
              if (rect.width > 0 && rect.height > 0) prevRect = rect;
              break;
            }
          }
        }
      }

      for (const status of cell.querySelectorAll<HTMLElement>(".oc-status-text")) {
        const badge = status.querySelector<HTMLElement>(".oc-status-badge");
        if (!badge || !visible(badge)) continue;
        const badgeRect = badge.getBoundingClientRect();
        const containerRect = status.getBoundingClientRect();
        const facts = [...status.children]
          .slice(1)
          .filter((child): child is HTMLElement => child instanceof HTMLElement && visible(child));
        for (const fact of facts) {
          const factRect = fact.getBoundingClientRect();
          const mark = fact.querySelector<HTMLElement>(".oc-fact-mark");
          const wrapped = factRect.top >= badgeRect.bottom - 1;
          if (wrapped) {
            if (mark) {
              const markRect = mark.getBoundingClientRect();
              if (markRect.right > containerRect.left + 0.5) unclippedWrappedStatusDots += 1;
            }
          } else {
            singleLineBadgeDetails += 1;
            const dotWalkRoot = mark ?? fact;
            const dotWalker = document.createTreeWalker(dotWalkRoot, NodeFilter.SHOW_TEXT);
            let dotRect: DOMRect | null = null;
            let dotNodeRef: Text | null = null;
            for (let n = dotWalker.nextNode() as Text | null; n; n = dotWalker.nextNode() as Text | null) {
              const dotIdx = n.data.indexOf("·");
              if (dotIdx < 0) continue;
              range.setStart(n, dotIdx);
              range.setEnd(n, dotIdx + 1);
              dotRect = range.getBoundingClientRect();
              dotNodeRef = n;
              break;
            }
            if (dotRect && dotRect.width > 0) {
              const detailWalker = document.createTreeWalker(fact, NodeFilter.SHOW_TEXT);
              let detailLeft: number | null = null;
              for (let n = detailWalker.nextNode() as Text | null; n; n = detailWalker.nextNode() as Text | null) {
                if (n.parentElement?.closest(".oc-fact-mark") || n === dotNodeRef) continue;
                const match = /\S/.exec(n.data);
                if (!match) continue;
                range.setStart(n, match.index);
                range.setEnd(n, match.index + 1);
                detailLeft = range.getBoundingClientRect().left;
                break;
              }
              if (detailLeft !== null) {
                const leftGap = dotRect.left - badgeRect.right;
                const rightGap = detailLeft - dotRect.right;
                if (Math.abs(leftGap - rightGap) > 3) {
                  lopsidedSingleLineDots.push({
                    leftGap: Math.round(leftGap * 10) / 10,
                    rightGap: Math.round(rightGap * 10) / 10,
                  });
                }
              }
            }
          }
        }
      }
    }

    return { wrappedVisibleDots, unclippedWrappedStatusDots, lopsidedSingleLineDots, singleLineBadgeDetails };
  });
}

async function settleLayout(page: Page) {
  await page.evaluate(
    () => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))),
  );
}

test("at 1440 px a register keeps its columns and leaves at least the design's gap between neighbouring columns' text", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openPolicies(page, { wrapping: true });
  const table = page.getByRole("table", { name: "Required by the active frameworks" });
  await expect(table.locator("tbody tr")).toHaveCount(2);
  await settleLayout(page);

  const { columns, closest, gap } = await readSpacing(table);
  expect(columns, "the register must stay in columns at 1440 px so the gap is really checked").toBeGreaterThan(1);
  expect(closest, "neighbouring columns' text must be measured").not.toBeNull();
  expect(
    closest!,
    `a column's text sits ${closest} px from the next column's text, closer than the ${gap} px design gap`,
  ).toBeGreaterThanOrEqual(gap - 0.5);
});

test("while a register shows columns, a person's name, Revision 1 and a separator with the text before it each stay on one line", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openPolicies(page);
  const required = page.getByRole("table", { name: "Required by the active frameworks" });
  const policies = page.getByRole("table", { name: "Policies", exact: true });
  await expect(required.locator("tbody tr")).toHaveCount(2);
  await expect(policies.locator("tbody tr")).toHaveCount(1);

  for (const width of [1440, 1280, 1152, 1088, 1072, 1040, 1024]) {
    await page.setViewportSize({ width, height: 900 });
    await settleLayout(page);

    const requiredReport = await measurePhrases(required, ["Revision 1", "In force"]);
    const policiesReport = await measurePhrases(policies, ["Priya Shah", "Revision 1"]);
    const requiredSeparators = await auditSeparators(required);
    const policiesSeparators = await auditSeparators(policies);

    if (width === 1440) {
      expect(requiredReport.columns, "Required policies must keep columns at 1440 px").toBeGreaterThan(1);
      expect(policiesReport.columns, "Policies register must keep columns at 1440 px").toBeGreaterThan(1);
    }

    expect(requiredSeparators.wrappedVisibleDots, `Required policies visible wrapped "·" at ${width} px`).toBe(0);
    expect(requiredSeparators.unclippedWrappedStatusDots, `Required policies unclipped wrapped status "·" at ${width} px`).toBe(0);
    expect(requiredSeparators.lopsidedSingleLineDots, `Required policies lopsided "·" spacing at ${width} px`).toEqual([]);
    expect(policiesSeparators.wrappedVisibleDots, `Policies register visible wrapped "·" at ${width} px`).toBe(0);
    expect(policiesSeparators.unclippedWrappedStatusDots, `Policies register unclipped wrapped status "·" at ${width} px`).toBe(0);
    expect(policiesSeparators.lopsidedSingleLineDots, `Policies register lopsided "·" spacing at ${width} px`).toEqual([]);

    if (requiredReport.columns > 1) {
      expect(requiredReport.linesByPhrase["Revision 1"], `Required policies Revision 1 split at ${width} px`).toBe(1);
      expect(requiredReport.linesByPhrase["In force"], `Required policies status badge split at ${width} px`).toBe(1);
    }

    if (policiesReport.columns > 1) {
      expect(policiesReport.linesByPhrase["Priya Shah"], `Policies register owner split at ${width} px`).toBe(1);
      expect(policiesReport.linesByPhrase["Revision 1"], `Policies register Revision 1 split at ${width} px`).toBe(1);
    }
  }
});

test("outside wide stackable registers, long URLs and baseline titles wrap without horizontal overflow", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const gitlab: Connector = {
    provider: "gitlab",
    collection: "connected",
    health: "healthy",
    healthReason: null,
    resources: ["https://gitlab.internal.northwind-holdings.example", "northwind/api", "northwind/web"],
    secretReference: { source: "file", reference: "/run/secrets/gitlab_token" },
    previousSecretReference: null,
    rotatedAt: null,
    disconnected: null,
    lastAttemptAt: "2026-12-05T09:00:00Z",
    lastCompleteRunAt: "2026-12-05T09:00:00Z",
    lastRunCoverage: "complete",
    nextRunAt: "2026-12-06T09:00:00Z",
    collectedResource: null,
    secretProblem: null,
    actions: { validate: false, changeScope: false, rotateSecret: false },
  };
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/connectors\/inventory$/, (route) =>
    route.fulfill({ json: { access: actor, connectors: [gitlab] } }),
  );
  await page.route(/\/api\/connectors\/google-cloud$/, (route) =>
    route.fulfill({
      json: {
        access: actor, configured: false, tests: [], scopeKind: null, scope: [], serviceAccount: null,
        credentialSource: null, schedule: null, health: "not_configured", lastRun: null, projects: [],
      },
    }),
  );
  await page.route(/\/api\/connectors\/slack$/, (route) =>
    route.fulfill({
      json: {
        configured: false, installMethod: null, requiredScopes: ["users:read"], connection: null,
        latestRun: null, health: "not_configured", enterpriseInstallOffered: false,
      },
    }),
  );
  await page.route(/\/api\/email-domains$/, (route) =>
    route.fulfill({
      json: { access: actor, resolver: "1.1.1.1", running: false, schedule: null, lastRun: null, domains: [] },
    }),
  );
  await page.route(/\/api\/people-joins$/, (route) =>
    route.fulfill({
      json: {
        access: actor, activePeopleCount: 0, leaverGraceDays: 1, latestScreeningImport: null,
        latestTrainingImport: null, latestRun: null,
      },
    }),
  );

  await page.goto("/connectors");
  const connectorsTable = page.getByRole("table", { name: "Connectors" });
  const gitlabRow = connectorsTable.getByRole("row").filter({ hasText: "https://gitlab.internal.northwind-holdings.example" });
  await expect(gitlabRow).toBeVisible();
  await settleLayout(page);
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
    "ConnectorTable with a long URL before · must not overflow 360 px",
  ).toBeLessThanOrEqual(360);
  expect(
    await gitlabRow.evaluate((row) =>
      [...row.querySelectorAll<HTMLElement>("td")].some((cell) => cell.scrollWidth > cell.clientWidth + 1),
    ),
    "ConnectorTable GitLab cell must wrap a long URL before · without overflowing or clipping",
  ).toBe(false);
  await expect(connectorsTable.locator(".oc-whole-unit")).toHaveCount(0);

  await openPolicies(page, {
    policyTitle: "AWS-PRODUCTION-US-EAST-1-SECURITY-BASELINE 2026.1",
  });
  const policies = page.getByRole("table", { name: "Policies", exact: true });
  await expect(policies).toContainText("AWS-PRODUCTION-US-EAST-1-SECURITY-BASELINE 2026.1");
  await settleLayout(page);
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
    "Stacked policy rows with long baseline titles must not overflow 360 px",
  ).toBeLessThanOrEqual(360);
  await expect(policies.locator(".oc-whole-unit")).toHaveCount(0);
});

async function openIso27001(page: Page, section: "overview" | "soa" | "clauses") {
  const activeIsoPack: PackSummary = {
    origin: "shipped",
    framework: "iso-iec-27001",
    edition: "2022",
    name: "ISO/IEC 27001",
    sourceNote: "ISO/IEC 27001:2022",
    licenceNote: "Paraphrased",
    requirementCount: 100,
    mappedRequirementCount: 2,
    active: true,
    activation: { active: true, recordedByMemberId: actor.memberId, recordedAt: "2026-12-01T00:00:00Z" },
    recorded: { recordedByMemberId: actor.memberId, recordedAt: "2026-12-01T00:00:00Z" },
  };
  const soaVersion2: Iso27001SoaHeader = {
    id: "2",
    versionNumber: 2,
    status: "approved",
    title: "ISO/IEC 27001:2022 Statement of Applicability",
    edition: "2022",
    revision: 1,
    createdAt: "2026-12-08T10:00:00Z",
    createdByMemberId: actor.memberId,
    createdBy: marcus,
    updatedAt: "2026-12-08T10:00:00Z",
    updatedByMemberId: actor.memberId,
    updatedBy: marcus,
    approvedAt: "2026-12-08T11:00:00Z",
    approvedByMemberId: priya.id,
    approvedBy: priya,
    singleOperator: false,
    approvalNote: null,
    contentDigest: "a".repeat(64),
    seededFromAdopted: true,
    applicableCount: 93,
    excludedCount: 0,
    missingJustificationCount: 0,
    implementedCount: 93,
    inProgressCount: 0,
    notImplementedCount: 0,
    unlinkedApplicableCount: 0,
  };
  const soaVersion1: Iso27001SoaHeader = {
    ...soaVersion2,
    id: "1",
    versionNumber: 1,
    title: "Initial Statement of Applicability",
    createdAt: "2026-11-08T10:00:00Z",
    updatedAt: "2026-11-08T10:00:00Z",
    approvedAt: "2026-11-08T11:00:00Z",
    contentDigest: "b".repeat(64),
  };
  const readiness: Iso27001IsmsReadinessResponse = {
    access: actor,
    packActivated: true,
    readiness: {
      asOf: "2026-12-08T10:00:00Z",
      judgedOn: "2026-12-08",
      figure: { met: 10, applicable: 100, percent: 10, dueSoon: 0, notMet: 90, notApplicable: 0 },
      evidenceNotDefinedCount: 0,
      clausesSummary: { total: 7, met: 1, dueSoon: 0, notMet: 6, notApplicable: 0 },
      annexASummary: { total: 93, met: 9, dueSoon: 0, notMet: 84, notApplicable: 0 },
    },
    soaSummary: {
      latestApproved: soaVersion2,
      activeDraft: null,
      approvedCount: 2,
      canSeedFromAdopted: false,
      adoptedIsoControlCount: 65,
    },
    riskSummary: {
      methodDocumented: true,
      methodUpdatedAt: "2026-12-08T10:00:00Z",
      totalRisks: 1,
      untreatedCount: 0,
      acceptedWithoutApprovalCount: 0,
      overdueTreatmentItemCount: 0,
      latestSnapshot: null,
      snapshotCount: 0,
    },
    clauses: [
      {
        clause: "5",
        title: "Leadership, policies and roles",
        readinessState: "met",
        metrics: [{ key: "policies_in_force", label: "Policies in force", count: 2 }],
        links: [{ label: "Policies", view: "policies", section: null, count: 2 }],
      },
    ],
    traceability: [],
    gaps: [],
    reviewerDispositions: [
      {
        engagementId: "1",
        engagementTitle: "ISO 27001 Stage 1 Audit",
        assuranceType: "iso27001_stage1",
        targetKind: "iso27001_soa",
        targetId: "2",
        targetTitle: "ISO/IEC 27001:2022 SoA v2",
        disposition: "accepted",
        rationale: "Reviewed against Annex A.",
        recordedAt: "2026-12-08T12:00:00Z",
        reviewer: { id: "ext-email", displayName: "external.lead.auditor@northwind-compliance-holdings.example" },
      },
      {
        engagementId: "1",
        engagementTitle: "ISO 27001 Stage 1 Audit",
        assuranceType: "iso27001_stage1",
        targetKind: "risk_snapshot",
        targetId: "1",
        targetTitle: "Q4 2026 ISO Risk Freeze",
        disposition: "follow_up_requested",
        rationale: "Confirm vendor tiering.",
        recordedAt: "2026-12-08T12:10:00Z",
        reviewer: { id: "ext-num", displayName: "Audit Reviewer 2" },
      },
    ],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, packs: [activeIsoPack], nextBefore: null } }),
  );
  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) => route.fulfill({ json: readiness }));
  await page.route(/\/api\/iso-27001\/soa-versions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, versions: [soaVersion2, soaVersion1], nextBefore: null } }),
  );
  await page.route(/\/api\/iso-27001\/soa-versions\/\d+$/, (route) =>
    route.fulfill({ json: { access: actor, version: soaVersion2, entries: [] } }),
  );
  await page.route(/\/api\/iso-27001\/objectives(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, objectives: [], nextBefore: null } }),
  );
  await page.route("**/api/program/risks/method", (route) =>
    route.fulfill({ json: { access: actor, method: null } }),
  );
  await page.route(/\/api\/program\/risks\/snapshots(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, snapshots: [], nextBefore: null } }),
  );
  await page.route("**/api/controls*", (route) =>
    route.fulfill({ json: { access: actor, controls: [], nextBefore: null } }),
  );

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`/iso-27001?section=${section}`);
}

test("JSX-interpolated numbered labels stay whole in wide registers", async ({ page }) => {
  await openIso27001(page, "soa");
  const versionHistory = page.getByRole("table", { name: "Statement of Applicability version history" });
  await expect(versionHistory.locator("tbody tr")).toHaveCount(2);
  await settleLayout(page);
  const versionReport = await measurePhrases(versionHistory, ["Version 2"]);
  expect(versionReport.columns).toBeGreaterThan(1);
  expect(versionReport.linesByPhrase["Version 2"]).toBe(1);
  await expect(versionHistory.locator(".oc-whole-unit", { hasText: "Version 2" })).toHaveCount(1);
});

test("email reviewers in DispositionText wrap at separators without collapsing wide registers or nesting whole units", async ({ page }) => {
  await openIso27001(page, "overview");
  const dispTable = page.getByRole("table", { name: "External reviewer dispositions" });
  await expect(dispTable.locator("tbody tr")).toHaveCount(2);
  await settleLayout(page);
  const dispReport = await measurePhrases(dispTable, ["Accepted"]);
  const dispSeparators = await auditSeparators(dispTable);
  expect(dispReport.columns, "email reviewer in DispositionText must wrap and keep columns at 1440 px").toBeGreaterThan(1);
  expect(dispReport.linesByPhrase["Accepted"], "Accepted status badge must stay on one line").toBe(1);
  expect(dispSeparators.wrappedVisibleDots, "DispositionText must never show a visible wrapped leading ·").toBe(0);
  expect(dispSeparators.unclippedWrappedStatusDots, "DispositionText wrapped status · must stay clipped").toBe(0);
  expect(dispSeparators.lopsidedSingleLineDots, "DispositionText single-line · must be evenly spaced").toEqual([]);
  await expect(
    dispTable.locator(".oc-break-at-separators", { hasText: "external.lead.auditor@northwind-compliance-holdings.example" }),
  ).toHaveCount(1);
  await expect(dispTable.locator(".oc-person-whole .oc-whole-unit")).toHaveCount(0);
});
