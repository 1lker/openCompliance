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

async function openPolicies(page: Page, options: { wrapping?: boolean } = {}) {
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
    route.fulfill({ json: { access: actor, policies: [basePolicy], nextBefore: null } }),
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
    const textEdges = (cell: Element) => {
      const range = document.createRange();
      let left = Infinity;
      let right = -Infinity;
      const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
      for (let text = walker.nextNode() as Text | null; text; text = walker.nextNode() as Text | null) {
        for (const word of text.data.matchAll(/\S+/g)) {
          range.setStart(text, word.index ?? 0);
          range.setEnd(text, (word.index ?? 0) + word[0].length);
          for (const rect of range.getClientRects()) {
            if (rect.width === 0) continue;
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

    const requiredReport = await measurePhrases(required, ["Revision 1", "force ·"]);
    const policiesReport = await measurePhrases(policies, ["Priya Shah", "Revision 1"]);

    if (width === 1440) {
      expect(requiredReport.columns, "Required policies must keep columns at 1440 px").toBeGreaterThan(1);
      expect(policiesReport.columns, "Policies register must keep columns at 1440 px").toBeGreaterThan(1);
    }

    if (requiredReport.columns > 1) {
      expect(requiredReport.linesByPhrase["Revision 1"], `Required policies Revision 1 split at ${width} px`).toBe(1);
      expect(requiredReport.linesByPhrase["force ·"], `Required policies separator split at ${width} px`).toBe(1);
    }

    if (policiesReport.columns > 1) {
      expect(policiesReport.linesByPhrase["Priya Shah"], `Policies register owner split at ${width} px`).toBe(1);
      expect(policiesReport.linesByPhrase["Revision 1"], `Policies register Revision 1 split at ${width} px`).toBe(1);
    }
  }
});
