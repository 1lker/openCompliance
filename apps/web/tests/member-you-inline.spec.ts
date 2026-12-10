import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { EvidenceRequest } from "../src/controls/evidenceRequestTransport";
import type { Control } from "../src/controls/transport";
import type { Finding, FindingDetails } from "../src/external-findings/transport";
import { person } from "./support/people";
import { selectElementText } from "./support/selection";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "operator-self",
  role: "operator",
};

const priya = person(operator.memberId, "Priya Shah");
const lena = person("tester-other", "Lena Fischer");
const omar = person("operator-other", "Omar Haddad");
const daniel = person("operator-daniel", "Daniel Okafor");
const alexandra = person(operator.memberId, "Alexandra Konstantinopoulou-Featherstonehaugh");

type MeasuredLabel = {
  left: number;
  right: number;
  top: number;
  bottom: number;
  height: number;
  clipped: boolean;
  elementTruncated: boolean;
  textOverflow: string;
  factLeft: number | null;
  factRight: number | null;
  containerLeft: number;
  containerRight: number;
};

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function countLabelOccurrences(text: string, label: string): number {
  const matches = text.match(new RegExp(`(?<![A-Za-z0-9])${escapeRegExp(label)}(?![A-Za-z0-9])`, "g"));
  return matches?.length ?? 0;
}

/** Asserts that `ariaSnapshot()` omits literal "·" and exposes every expected label exactly once. */
async function expectAriaReadsFactsOnce(container: Locator, labels: readonly string[]) {
  const aria = await container.ariaSnapshot();
  expect(aria).not.toContain("·");
  for (const label of labels) {
    expect(
      countLabelOccurrences(aria, label),
      `expected "${label}" to appear exactly once in ARIA snapshot:\n${aria}`,
    ).toBe(1);
  }
}

/**
 * Measures the visible (clip-intersected) bounding box and truncation state of exact text
 * substrings inside a container using Range rects intersected with any clipping ancestors.
 */
async function measureTextOrder(
  container: Locator,
  labels: readonly string[],
): Promise<Array<MeasuredLabel | null>> {
  return container.evaluate((root, wanted) => {
    const containerRect = root.getBoundingClientRect();
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const nodes: Text[] = [];
    for (let current = walker.nextNode(); current; current = walker.nextNode()) {
      const text = current as Text;
      if ((text.nodeValue ?? "").trim().length > 0) nodes.push(text);
    }
    return wanted.map((label) => {
      const exact = nodes.find((node) => (node.nodeValue ?? "").trim() === label);
      const candidates = exact ? [exact] : nodes;
      for (const node of candidates) {
        const value = node.nodeValue ?? "";
        const offset = value.indexOf(label);
        if (offset < 0) continue;
        const range = document.createRange();
        range.setStart(node, offset);
        range.setEnd(node, offset + label.length);
        const raw = range.getBoundingClientRect();
        if (raw.width === 0 && raw.height === 0) continue;

        let clipLeft = -Infinity;
        let clipRight = Infinity;
        let clipTop = -Infinity;
        let clipBottom = Infinity;
        for (let el = node.parentElement; el; el = el.parentElement) {
          const style = getComputedStyle(el);
          if (style.overflowX !== "visible" || style.overflowY !== "visible") {
            const box = el.getBoundingClientRect();
            if (style.overflowX !== "visible") {
              clipLeft = Math.max(clipLeft, box.left);
              clipRight = Math.min(clipRight, box.right);
            }
            if (style.overflowY !== "visible") {
              clipTop = Math.max(clipTop, box.top);
              clipBottom = Math.min(clipBottom, box.bottom);
            }
          }
          if (el === root) break;
        }

        const left = Math.max(raw.left, clipLeft);
        const right = Math.min(raw.right, clipRight);
        const top = Math.max(raw.top, clipTop);
        const bottom = Math.min(raw.bottom, clipBottom);
        const clipped = raw.left < clipLeft - 1 || raw.right > clipRight + 1;

        const parent = node.parentElement;
        const parentStyle = parent ? getComputedStyle(parent) : null;
        const elementTruncated = parent ? parent.scrollWidth > parent.clientWidth + 1 : false;
        const textOverflow = parentStyle?.textOverflow ?? "clip";

        const factEl = parent?.closest(".oc-fact") ?? null;
        const factRect = factEl && root.contains(factEl) ? factEl.getBoundingClientRect() : null;

        return {
          left,
          right,
          top,
          bottom,
          height: Math.max(0, bottom - top),
          clipped,
          elementTruncated,
          textOverflow,
          factLeft: factRect ? factRect.left : null,
          factRight: factRect ? factRect.right : null,
          containerLeft: containerRect.left,
          containerRight: containerRect.right,
        };
      }
      return null;
    });
  }, labels);
}

/**
 * Asserts that each label in `labels` sits left-to-right on the same visual line, every
 * supporting fact stays visible and unclipped with its separator slot inside the container,
 * selection omits "·", and ARIA exposes every label exactly once without "·".
 */
async function expectOneLineWithoutLiteralSeparator(
  container: Locator,
  labels: readonly string[],
  options: { expectNameTruncated?: boolean } = {},
) {
  const boxes = await measureTextOrder(container, labels);
  for (let i = 0; i < labels.length; i += 1) {
    expect(boxes[i], `expected rendered text box for ${labels[i]}`).not.toBeNull();
  }
  const first = boxes[0]!;
  expect(first.right - first.left, `${labels[0]} should have visible width`).toBeGreaterThan(0);
  if (options.expectNameTruncated) {
    expect(first.elementTruncated, `${labels[0]} should truncate horizontally when narrower than its text`).toBe(true);
    expect(first.textOverflow, `${labels[0]} should truncate with ellipsis`).toBe("ellipsis");
    expect(first.height, `${labels[0]} should stay on a single line`).toBeLessThanOrEqual(24);
  }
  for (let i = 1; i < boxes.length; i += 1) {
    const prev = boxes[i - 1]!;
    const curr = boxes[i]!;
    expect(curr.right - curr.left, `${labels[i]} should have visible width`).toBeGreaterThan(0);
    expect(curr.left, `${labels[i]} should sit to the right of ${labels[i - 1]}`).toBeGreaterThanOrEqual(prev.right - 1);
    expect(curr.top, `${labels[i]} should share a line with ${labels[0]}`).toBeLessThan(first.bottom);
    expect(curr.bottom, `${labels[i]} should share a line with ${labels[0]}`).toBeGreaterThan(first.top);
    expect(curr.clipped, `${labels[i]} should stay whole and unclipped`).toBe(false);
    expect(curr.right, `${labels[i]} should stay inside its container`).toBeLessThanOrEqual(curr.containerRight + 1);
    if (curr.factLeft !== null && curr.factRight !== null) {
      expect(curr.factLeft, `${labels[i]} separator slot should stay inside its container`).toBeGreaterThanOrEqual(
        curr.containerLeft - 1,
      );
      expect(curr.factRight, `${labels[i]} fact box should stay inside its container`).toBeLessThanOrEqual(
        curr.containerRight + 1,
      );
    }
  }

  const selected = await selectElementText(container);
  for (const label of labels) {
    expect(selected).toContain(label);
  }
  expect(selected).not.toContain("·");
  expect(await container.textContent()).not.toContain("·");
  await expectAriaReadsFactsOnce(container, labels);
}

async function mockBaseWorkspace(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

test(
  "findings register cells, record facts and peek keep a member's name and You on one line with no copied separator",
  { tag: ["@narrow", "@tablet", "@webkit"] },
  async ({ page }) => {
    await mockBaseWorkspace(page);

    const finding: Finding = {
      id: "finding-self",
      workspaceId: operator.workspaceId,
      title: "TLS 1.1 accepted on edge proxy",
      scope: "External TLS termination check.",
      createdByMemberId: operator.memberId,
      createdBy: priya,
      testerMemberId: lena.id,
      tester: lena,
      remediationOwnerMemberId: operator.memberId,
      remediationOwner: priya,
      createdAt: "2026-12-09T10:00:00Z",
      latestOutcome: "finding_confirmed",
    };
    const detail: FindingDetails = {
      ...finding,
      reports: [],
      nextBeforeRevision: null,
      reportFileLimits: null,
    };

    await page.route(/\/api\/external-findings(\/|\?|$)/, (route) => {
      const { pathname } = new URL(route.request().url());
      if (pathname === "/api/external-findings") {
        return route.fulfill({ json: { findings: [finding], nextAfter: null } });
      }
      return route.fulfill({ json: detail });
    });

    const width = page.viewportSize()!.width;

    // 1. Register table cell (above narrow stack breakpoint).
    await page.goto("/external-findings");
    const table = page.getByRole("table", { name: "Findings" });
    await expect(table).toBeVisible();
    if (width >= 640) {
      const row = table.getByRole("row").filter({ hasText: finding.title });
      const testerCell = row.getByRole("cell").nth(2);
      const ownerCell = row.getByRole("cell").nth(3);
      await expect(ownerCell).toContainText("Priya Shah");
      await expect(ownerCell).toContainText("You");

      await expectOneLineWithoutLiteralSeparator(ownerCell, ["Priya Shah", "You"]);

      const testerHeight = (await testerCell.locator(".oc-person-text").boundingBox())!.height;
      const ownerHeight = (await ownerCell.locator(".oc-person-text").boundingBox())!.height;
      expect(Math.abs(ownerHeight - testerHeight)).toBeLessThanOrEqual(2);
    }

    // 2. Peek side panel (Facts placement="peek").
    await page.goto(`/external-findings?peek=${finding.id}`);
    const peek = page.getByRole("dialog");
    await expect(peek).toBeVisible();
    const peekSelfPeople = peek.locator(".oc-person").filter({ hasText: "Priya Shah" });
    await expect(peekSelfPeople).toHaveCount(2);
    for (let index = 0; index < 2; index += 1) {
      await expectOneLineWithoutLiteralSeparator(peekSelfPeople.nth(index), ["Priya Shah", "You"]);
    }

    // 3. Full record page fact list (Facts placement="page").
    await page.goto(`/external-findings?finding=${finding.id}`);
    const record = page.locator("#finding-detail");
    await expect(record).toBeVisible();
    const recordSelfPeople = record.locator(".oc-person").filter({ hasText: "Priya Shah" });
    await expect(recordSelfPeople).toHaveCount(2);
    for (let index = 0; index < 2; index += 1) {
      await expectOneLineWithoutLiteralSeparator(recordSelfPeople.nth(index), ["Priya Shah", "You"]);
    }
  },
);

test(
  "unnamed self members and relationship+You facts stay on one line as separate decorative facts without literal separators",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    await mockBaseWorkspace(page);

    // Part A: Unnamed self member (ID only, no person object, no roster entry) in record facts.
    const unnamedFinding: FindingDetails = {
      id: "finding-unnamed-self",
      workspaceId: operator.workspaceId,
      title: "Outdated cipher suite on admin ingress",
      scope: "Admin ingress cipher check.",
      createdByMemberId: lena.id,
      createdBy: lena,
      testerMemberId: lena.id,
      tester: lena,
      remediationOwnerMemberId: operator.memberId,
      createdAt: "2026-12-09T11:00:00Z",
      latestOutcome: "finding_confirmed",
      reports: [],
      nextBeforeRevision: null,
      reportFileLimits: null,
    };

    await page.route(/\/api\/external-findings(\/|\?|$)/, (route) => {
      const { pathname } = new URL(route.request().url());
      if (pathname === "/api/external-findings") {
        return route.fulfill({ json: { findings: [unnamedFinding], nextAfter: null } });
      }
      return route.fulfill({ json: unnamedFinding });
    });

    await page.goto(`/external-findings?finding=${unnamedFinding.id}`);
    const record = page.locator("#finding-detail");
    const unnamedSelf = record.locator("dd").filter({ hasText: "Unknown member" });
    await expect(unnamedSelf).toHaveCount(1);
    await expectOneLineWithoutLiteralSeparator(unnamedSelf, ["Unknown member", "You"]);
    await expect(unnamedSelf.locator(".oc-fact")).toHaveCount(1);

    // Part B: Relationship + "You" (named and unnamed) on Activity via useMemberPeople(member, "Member").
    await page.route(/\/api\/workspace\/activity(?:\?|$)/, (route) => route.fulfill({
      json: {
        access: operator,
        events: [
          {
            id: "101",
            kind: "member_role_changed",
            memberId: operator.memberId,
            member: priya,
            actorMemberId: omar.id,
            actor: omar,
            previousMember: null,
            reviewer: null,
            recordedAt: "2026-12-09T12:00:00Z",
            checkId: null,
            externalFindingId: null,
            auditEngagementId: null,
            auditItemId: null,
            controlId: null,
            controlRevision: null,
          },
          {
            id: "100",
            kind: "access_issued",
            memberId: operator.memberId,
            member: null,
            actorMemberId: omar.id,
            actor: omar,
            previousMember: null,
            reviewer: null,
            recordedAt: "2026-12-09T11:30:00Z",
            checkId: null,
            externalFindingId: null,
            auditEngagementId: null,
            auditItemId: null,
            controlId: null,
            controlRevision: null,
          },
        ],
        nextBefore: null,
      },
    }));

    await page.goto("/activity");
    const table = page.getByRole("table", { name: "Activity events", exact: true });
    await expect(table).toBeVisible();
    const rows = table.getByRole("row");

    const namedRow = rows.filter({ hasText: "Priya Shah" });
    const namedPerson = namedRow.locator(".oc-person").filter({ hasText: "Priya Shah" });
    await expect(namedPerson).toHaveCount(1);
    await expectOneLineWithoutLiteralSeparator(namedPerson, ["Priya Shah", "Member", "You"]);
    await expect(namedPerson.locator(".oc-fact")).toHaveCount(2);

    const unnamedRow = rows.filter({ hasText: "Unknown member" });
    const unnamedTarget = page.viewportSize()!.width >= 640
      ? unnamedRow.getByRole("cell").last()
      : unnamedRow.locator(".oc-person-text").filter({ hasText: "Unknown member" });
    await expect(unnamedTarget).toBeVisible();
    await expectOneLineWithoutLiteralSeparator(unnamedTarget, ["Unknown member", "Member", "You"]);
    await expect(unnamedTarget.locator(".oc-fact")).toHaveCount(2);
  },
);

test(
  "unnamed MemberPerson with former-operator status renders separate decorative facts with no literal separator",
  { tag: "@webkit" },
  async ({ page }) => {
    await mockBaseWorkspace(page);

    const control: Control = {
      id: "17",
      title: "Rotate deployment approval keys",
      objective: "Record deployment key ownership.",
      scope: "Production deployment repositories",
      ownerMemberId: "former-unnamed-owner",
      ownerActive: false,
      applicability: "applicable",
      applicabilityRationale: null,
      nextReviewOn: "2027-03-01",
      createdByMemberId: operator.memberId,
      createdAt: "2026-12-02T01:23:45Z",
      revision: 1,
      revisedByMemberId: operator.memberId,
      revisedBy: priya,
      revisedAt: "2026-12-02T01:23:45Z",
    };

    const request: EvidenceRequest = {
      id: "21",
      controlId: control.id,
      controlRevision: control.revision,
      controlTitle: control.title,
      prompt: "Upload the signed rotation log.",
      assigneeMemberId: "former-unnamed-assignee",
      assigneeActive: false,
      dueOn: "2026-12-20",
      requestedAt: "2026-12-02T01:23:45Z",
      requestedByMemberId: operator.memberId,
      requestedBy: priya,
      status: "open",
      overdue: false,
      submission: null,
    };

    await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, controls: [control], nextBefore: null, hasMore: false, owners: [] },
    }));
    await page.route(/\/api\/controls\/17\/revisions(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, revisions: [control], nextBefore: null },
    }));
    await page.route("**/api/controls/17/evidence-items*", (route) => route.fulfill({
      json: { access: operator, items: [], nextAfter: null },
    }));
    await page.route("**/api/controls/17/evidence-items/library-changes*", (route) => route.fulfill({
      json: { access: operator, version: 1, changes: [] },
    }));
    await page.route("**/api/controls/17/evidence-links*", (route) => route.fulfill({
      json: { access: operator, links: [], nextBefore: null },
    }));
    await page.route("**/api/controls/17/manual-evidence*", (route) => route.fulfill({
      json: { access: operator, evidence: [], nextBefore: null },
    }));
    await page.route("**/api/controls/17/evidence-requests*", (route) => route.fulfill({
      json: { access: operator, requests: [request], nextBefore: null },
    }));
    await page.route("**/api/controls/17/prowler-evidence*", (route) => route.fulfill({
      json: { access: operator, findings: [], nextBefore: null },
    }));
    await page.route("**/api/controls/17/document-pins*", (route) => route.fulfill({
      json: { access: operator, pins: [], nextBefore: null },
    }));
    await page.route("**/api/controls/17/policies*", (route) => route.fulfill({
      json: { access: operator, links: [] },
    }));
    await page.route("**/api/controls/17/framework-references*", (route) => route.fulfill({
      json: { access: operator, references: [] },
    }));
    await page.route("**/api/controls/17/reviews*", (route) => route.fulfill({
      json: { access: operator, reviews: [], nextBefore: null },
    }));
    await page.route("**/api/controls/17/activity*", (route) => route.fulfill({
      json: { access: operator, events: [], nextBefore: null },
    }));

    // Inline MemberPerson with secondary="Assignee" and operator={false} (no person object).
    await page.goto("/controls/17");
    const requestBlock = page.getByText(request.prompt).locator("..").locator("..");
    const assigneeLine = requestBlock.locator(".oc-facts-line").first();
    await expect(assigneeLine).toBeVisible();
    await expectOneLineWithoutLiteralSeparator(assigneeLine, ["Unknown member", "Assignee", "No longer an operator"]);
    await expect(
      assigneeLine.locator(".oc-person-text").filter({ hasText: "Unknown member" }).locator(".oc-fact"),
    ).toHaveCount(2);

    // Stacked MemberPerson on Controls register with operator={false} (no person object).
    await page.goto("/controls");
    const row = page.getByRole("table", { name: "Control definitions", exact: true }).getByRole("row").filter({ hasText: control.title });
    const ownerCell = row.getByRole("cell").filter({ hasText: "Unknown member" });
    await expect(ownerCell).toHaveCount(1);
    await expect(ownerCell.locator(".oc-fact")).toHaveCount(1);
    const selected = await selectElementText(ownerCell);
    expect(selected).toContain("Unknown member");
    expect(selected).toContain("No longer an operator");
    expect(selected).not.toContain("·");
    await expectAriaReadsFactsOnce(ownerCell, ["Unknown member", "No longer an operator"]);
  },
);

test(
  "a long member name truncates with an ellipsis while You stays on one line, visible and whole, with full name available",
  { tag: ["@narrow", "@tablet", "@webkit"] },
  async ({ page }) => {
    const danielOperator: WorkspaceAccess = {
      workspaceId: operator.workspaceId,
      memberId: daniel.id,
      role: "operator",
    };

    const longNameFinding: Finding = {
      id: "finding-long-name",
      workspaceId: operator.workspaceId,
      title: "Wildcard CORS header on public asset bucket",
      scope: "Public asset bucket headers.",
      createdByMemberId: alexandra.id,
      createdBy: alexandra,
      testerMemberId: alexandra.id,
      tester: alexandra,
      remediationOwnerMemberId: alexandra.id,
      remediationOwner: alexandra,
      createdAt: "2026-12-09T10:00:00Z",
      latestOutcome: "finding_confirmed",
    };
    const longNameDetail: FindingDetails = {
      ...longNameFinding,
      reports: [],
      nextBeforeRevision: null,
      reportFileLimits: null,
    };

    const ordinaryFinding: Finding = {
      id: "finding-ordinary-name",
      workspaceId: operator.workspaceId,
      title: "SSH password login enabled on bastion host",
      scope: "Bastion host authentication check.",
      createdByMemberId: lena.id,
      createdBy: lena,
      testerMemberId: lena.id,
      tester: lena,
      remediationOwnerMemberId: daniel.id,
      remediationOwner: daniel,
      createdAt: "2026-12-09T09:00:00Z",
      latestOutcome: "finding_confirmed",
    };

    let activeSession: WorkspaceAccess = operator;
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: activeSession }));
    await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route(/\/api\/external-findings(\/|\?|$)/, (route) => {
      const { pathname } = new URL(route.request().url());
      if (pathname === "/api/external-findings") {
        return route.fulfill({ json: { findings: [longNameFinding, ordinaryFinding], nextAfter: null } });
      }
      return route.fulfill({ json: longNameDetail });
    });

    const width = page.viewportSize()!.width;
    const expectNoHorizontalOverflow = async () => {
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow).toBeLessThanOrEqual(0);
    };

    // 1. External findings register: 360 px narrow cell, 768 px narrow column, and 1440 px desktop column.
    await page.goto("/external-findings");
    const table = page.getByRole("table", { name: "Findings" });
    await expect(table).toBeVisible();
    const longRow = table.getByRole("row").filter({ hasText: longNameFinding.title });
    if (width < 640) {
      const narrowCell = longRow.getByRole("cell").first();
      const longPerson = narrowCell.locator(".oc-person").filter({ hasText: alexandra.displayName });
      await expect(longPerson).toHaveCount(1);
      await expectOneLineWithoutLiteralSeparator(
        longPerson,
        [alexandra.displayName, "Tester", "You"],
        { expectNameTruncated: true },
      );
      const cellBox = (await narrowCell.boundingBox())!;
      const personBox = (await longPerson.boundingBox())!;
      expect(personBox.x + personBox.width).toBeLessThanOrEqual(cellBox.x + cellBox.width + 1);
    } else {
      const ownerCell = longRow.getByRole("cell").nth(3);
      await expectOneLineWithoutLiteralSeparator(
        ownerCell,
        [alexandra.displayName, "You"],
        { expectNameTruncated: true },
      );
      // Hovering the truncated name reveals the full name in the shared truncation tooltip.
      const truncatedName = ownerCell.locator(".oc-person-name");
      await truncatedName.hover();
      await expect(page.getByRole("tooltip")).toContainText(alexandra.displayName);
      await page.mouse.move(0, 0);
    }
    await expectNoHorizontalOverflow();

    // 2. Peek side panel (narrow 360 px truncates; wide 768/1440 keeps one line).
    await page.goto(`/external-findings?peek=${longNameFinding.id}`);
    const peek = page.getByRole("dialog");
    await expect(peek).toBeVisible();
    const peekPeople = peek.locator(".oc-person").filter({ hasText: alexandra.displayName });
    await expect(peekPeople).toHaveCount(3);
    for (let index = 0; index < 3; index += 1) {
      await expectOneLineWithoutLiteralSeparator(
        peekPeople.nth(index),
        [alexandra.displayName, "You"],
        { expectNameTruncated: width < 640 },
      );
    }
    await expectNoHorizontalOverflow();

    // 3. Full record page fact strip (360 px single column and 1440 px 5-column strip both truncate).
    await page.goto(`/external-findings?finding=${longNameFinding.id}`);
    const record = page.locator("#finding-detail");
    await expect(record).toBeVisible();
    const recordPeople = record.locator(".oc-person").filter({ hasText: alexandra.displayName });
    await expect(recordPeople).toHaveCount(3);
    for (let index = 0; index < 3; index += 1) {
      await expectOneLineWithoutLiteralSeparator(
        recordPeople.nth(index),
        [alexandra.displayName, "You"],
        { expectNameTruncated: width < 640 || width >= 1024 },
      );
    }
    await expectNoHorizontalOverflow();

    // 4. Ordinary-length signed-in name ("Daniel Okafor") in a narrow 768 px register table cell.
    if (width >= 640 && width < 1024) {
      activeSession = danielOperator;
      await page.goto("/external-findings");
      const danielTable = page.getByRole("table", { name: "Findings" });
      await expect(danielTable).toBeVisible();
      const danielRow = danielTable.getByRole("row").filter({ hasText: ordinaryFinding.title });
      const testerCell = danielRow.getByRole("cell").nth(2);
      const ownerCell = danielRow.getByRole("cell").nth(3);
      await expectOneLineWithoutLiteralSeparator(
        ownerCell,
        [daniel.displayName, "You"],
        { expectNameTruncated: true },
      );
      const testerHeight = (await testerCell.locator(".oc-person-text").boundingBox())!.height;
      const ownerHeight = (await ownerCell.locator(".oc-person-text").boundingBox())!.height;
      expect(Math.abs(ownerHeight - testerHeight)).toBeLessThanOrEqual(2);
    }

    // 5. Multi-fact inline MemberPerson with former-operator status keeps status untruncated and readable.
    activeSession = operator;
    const control: Control = {
      id: "19",
      title: "Verify production key rotation logs",
      objective: "Ensure key rotation evidence stays assigned to an active operator.",
      scope: "Production signing keys",
      ownerMemberId: alexandra.id,
      owner: alexandra,
      ownerActive: false,
      applicability: "applicable",
      applicabilityRationale: null,
      nextReviewOn: "2027-03-01",
      createdByMemberId: operator.memberId,
      createdAt: "2026-12-02T01:23:45Z",
      revision: 1,
      revisedByMemberId: operator.memberId,
      revisedBy: priya,
      revisedAt: "2026-12-02T01:23:45Z",
    };
    const request: EvidenceRequest = {
      id: "23",
      controlId: control.id,
      controlRevision: control.revision,
      controlTitle: control.title,
      prompt: "Attach the signed rotation attestation.",
      assigneeMemberId: alexandra.id,
      assignee: alexandra,
      assigneeActive: false,
      dueOn: "2026-12-20",
      requestedAt: "2026-12-02T01:23:45Z",
      requestedByMemberId: lena.id,
      requestedBy: lena,
      status: "open",
      overdue: false,
      submission: null,
    };

    await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, controls: [control], nextBefore: null, hasMore: false, owners: [] },
    }));
    await page.route(/\/api\/controls\/19\/revisions(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, revisions: [control], nextBefore: null },
    }));
    await page.route("**/api/controls/19/evidence-items*", (route) => route.fulfill({
      json: { access: operator, items: [], nextAfter: null },
    }));
    await page.route("**/api/controls/19/evidence-items/library-changes*", (route) => route.fulfill({
      json: { access: operator, version: 1, changes: [] },
    }));
    await page.route("**/api/controls/19/evidence-links*", (route) => route.fulfill({
      json: { access: operator, links: [], nextBefore: null },
    }));
    await page.route("**/api/controls/19/manual-evidence*", (route) => route.fulfill({
      json: { access: operator, evidence: [], nextBefore: null },
    }));
    await page.route("**/api/controls/19/evidence-requests*", (route) => route.fulfill({
      json: { access: operator, requests: [request], nextBefore: null },
    }));
    await page.route("**/api/controls/19/prowler-evidence*", (route) => route.fulfill({
      json: { access: operator, findings: [], nextBefore: null },
    }));
    await page.route("**/api/controls/19/document-pins*", (route) => route.fulfill({
      json: { access: operator, pins: [], nextBefore: null },
    }));
    await page.route("**/api/controls/19/policies*", (route) => route.fulfill({
      json: { access: operator, links: [] },
    }));
    await page.route("**/api/controls/19/framework-references*", (route) => route.fulfill({
      json: { access: operator, references: [] },
    }));
    await page.route("**/api/controls/19/reviews*", (route) => route.fulfill({
      json: { access: operator, reviews: [], nextBefore: null },
    }));
    await page.route("**/api/controls/19/activity*", (route) => route.fulfill({
      json: { access: operator, events: [], nextBefore: null },
    }));

    await page.goto("/controls/19");
    const requestBlock = page.getByText(request.prompt).locator("..").locator("..");
    const assigneePerson = requestBlock.locator(".oc-person").filter({ hasText: alexandra.displayName });
    await expect(assigneePerson).toHaveCount(1);
    const statusFact = assigneePerson.locator(".oc-fact").filter({ hasText: "No longer an operator" });
    await expect(statusFact).toBeVisible();
    const statusMetrics = await statusFact.evaluate((el) => ({
      scrollWidth: el.scrollWidth,
      clientWidth: el.clientWidth,
      textOverflow: getComputedStyle(el).textOverflow,
    }));
    expect(statusMetrics.scrollWidth).toBeLessThanOrEqual(statusMetrics.clientWidth + 1);
    expect(statusMetrics.textOverflow).not.toBe("ellipsis");
    await expectAriaReadsFactsOnce(assigneePerson, [alexandra.displayName, "Assignee", "No longer an operator"]);
    await expectNoHorizontalOverflow();
  },
);
