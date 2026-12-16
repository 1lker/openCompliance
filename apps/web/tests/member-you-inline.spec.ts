import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { EvidenceRequest } from "../src/controls/evidenceRequestTransport";
import type { Control } from "../src/controls/transport";
import type { Finding, FindingDetails } from "../src/external-findings/transport";
import type { components } from "../src/generated/schema";
import {
  digest as auditDigest,
  mina as auditMina,
  mockOperatorWorld,
  northwindWorld,
  operator as auditOperator,
  priya as auditPriya,
  reviewerRecord,
} from "./support/auditTeamMocks";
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

    // 1. Register row meta line (every width): each person is one fact, labelled with their role and You.
    await page.goto("/external-findings");
    const table = page.getByRole("table", { name: "Findings" });
    await expect(table).toBeVisible();
    const row = table.getByRole("row").filter({ hasText: finding.title });
    const testerFact = row.locator(".oc-fact").filter({ hasText: "Lena Fischer" });
    const ownerFact = row.locator(".oc-fact").filter({ hasText: "Priya Shah" });
    await expect(testerFact).toHaveText("Tester: Lena Fischer");
    await expect(ownerFact).toHaveText("Owner: Priya Shah (you)");
    await expectOneLineWithoutLiteralSeparator(ownerFact, ["Owner", "Priya Shah", "you"]);
    await expectOneLineWithoutLiteralSeparator(testerFact, ["Tester", "Lena Fischer"]);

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
  "findings register meta line says when the tester or the remediation owner left the workspace",
  { tag: ["@narrow", "@tablet"] },
  async ({ page }) => {
    await mockBaseWorkspace(page);
    const left = person(lena.id, lena.displayName, false);
    const finding: Finding = {
      id: "finding-left",
      workspaceId: operator.workspaceId,
      title: "Open redirect on the login callback",
      scope: "Login callback validation.",
      createdByMemberId: operator.memberId,
      createdBy: priya,
      testerMemberId: left.id,
      tester: left,
      remediationOwnerMemberId: omar.id,
      remediationOwner: { ...omar, active: false },
      createdAt: "2026-12-09T10:00:00Z",
      latestOutcome: "finding_confirmed",
    };
    await page.route(/\/api\/external-findings(\/|\?|$)/, (route) => route.fulfill({
      json: { findings: [finding], nextAfter: null },
    }));

    await page.goto("/external-findings");
    const row = page.getByRole("table", { name: "Findings" }).getByRole("row").filter({ hasText: finding.title });
    await expect(row.locator(".oc-fact").filter({ hasText: "Lena Fischer" })).toHaveText("Tester: Lena Fischer (left the workspace)");
    await expect(row.locator(".oc-fact").filter({ hasText: "Omar Haddad" })).toHaveText("Owner: Omar Haddad (left the workspace)");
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
      json: { access: operator, links: [], nextBefore: null },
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

    // Controls register meta line with operator={false} (no person object): the owner is one fact, the status in brackets.
    await page.goto("/controls");
    const row = page.getByRole("table", { name: "Control definitions", exact: true }).getByRole("row").filter({ hasText: control.title });
    const ownerFact = row.locator(".oc-fact").filter({ hasText: "Unknown member" });
    await expect(ownerFact).toHaveText("Unknown member (no longer an operator)");
    await expectOneLineWithoutLiteralSeparator(ownerFact, ["Unknown member", "no longer an operator"]);
    await expectAriaReadsFactsOnce(row.locator(".oc-list-row-meta-line"), ["Unknown member"]);

    // Stacked MemberPerson in ControlPeek with operator={false} (no person object).
    await row.getByRole("link", { name: control.title }).click();
    const peek = page.getByRole("dialog", { name: control.title, exact: true });
    const peekOwner = peek.locator(".oc-person-text").filter({ hasText: "Unknown member" });
    await expect(peekOwner).toHaveCount(1);
    await expect(peekOwner.locator(".oc-fact")).toHaveCount(1);
    const peekSelected = await selectElementText(peekOwner);
    expect(peekSelected).toContain("Unknown member");
    expect(peekSelected).toContain("No longer an operator");
    expect(peekSelected).not.toContain("·");
    await expectAriaReadsFactsOnce(peekOwner, ["Unknown member", "No longer an operator"]);
  },
);

test(
  "a long member name stays on one register meta line with the whole name on hover, and truncates beside You in the peek and record, with the full name available",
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

    // 1. External findings register: the facts keep the whole name and You, on one meta line at every width.
    await page.goto("/external-findings");
    const table = page.getByRole("table", { name: "Findings" });
    await expect(table).toBeVisible();
    const longRow = table.getByRole("row").filter({ hasText: longNameFinding.title });
    const longFacts = longRow.locator(".oc-fact").filter({ hasText: alexandra.displayName });
    await expect(longFacts).toHaveText([
      `Tester: ${alexandra.displayName} (you)`,
      `Owner: ${alexandra.displayName} (you)`,
    ]);
    // The meta is one line; where the whole name does not fit it ends in an ellipsis, and the row's meta keeps the whole
    // names, roles and You on hover.
    const longMeta = longRow.locator(".oc-list-row-meta");
    await expect(longMeta).toHaveAttribute(
      "title",
      `Tester: ${alexandra.displayName} (you), Owner: ${alexandra.displayName} (you)`,
    );
    const isOneLine = await longRow.locator(".oc-facts-line").evaluate((meta) => (
      meta.getBoundingClientRect().height < Number.parseFloat(getComputedStyle(meta).fontSize) * 2
    ));
    expect(isOneLine, "the meta stays on one line").toBe(true);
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

    // 4. Ordinary-length signed-in name ("Daniel Okafor") stays on one line on the register's meta line.
    activeSession = danielOperator;
    await page.goto("/external-findings");
    const danielTable = page.getByRole("table", { name: "Findings" });
    await expect(danielTable).toBeVisible();
    const danielRow = danielTable.getByRole("row").filter({ hasText: ordinaryFinding.title });
    const danielFact = danielRow.locator(".oc-fact").filter({ hasText: daniel.displayName });
    await expect(danielFact).toHaveText(`Owner: ${daniel.displayName} (you)`);
    await expectOneLineWithoutLiteralSeparator(danielFact, ["Owner", daniel.displayName, "you"]);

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
      json: { access: operator, links: [], nextBefore: null },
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

/**
 * Verifies that an inline `Person` with secondary metadata keeps both the person's full name and
 * every character of its secondary text visible, unclipped, untruncated, and inside its host
 * container without horizontal overflow.
 */
async function expectPersonAndSecondaryUnclipped(
  personEl: Locator,
  hostContainer: Locator,
  name: string,
  expectedParts: readonly string[],
) {
  await expect(personEl).toBeVisible();
  await expect(personEl).toContainText(name);
  for (const part of expectedParts) {
    await expect(personEl).toContainText(part);
  }

  const hostBox = (await hostContainer.boundingBox())!;
  expect(hostBox).not.toBeNull();
  const audit = await personEl.evaluate(
    (root, { hostLeft, hostRight, expectedName }) => {
      const textRoot = root.querySelector(".oc-person-text") ?? root;
      const rootRect = root.getBoundingClientRect();
      const walker = document.createTreeWalker(textRoot, NodeFilter.SHOW_TEXT);
      const issues: string[] = [];
      let nameVisibleWidth = 0;

      for (let current = walker.nextNode(); current; current = walker.nextNode()) {
        const node = current as Text;
        const text = (node.nodeValue ?? "").trim();
        if (!text) continue;

        const parent = node.parentElement;
        if (!parent) continue;

        let clipLeft = hostLeft;
        let clipRight = hostRight;
        let clipTop = -Infinity;
        let clipBottom = Infinity;
        for (let el: HTMLElement | null = parent; el; el = el.parentElement) {
          const style = getComputedStyle(el);
          const box = el.getBoundingClientRect();
          if (style.overflowX !== "visible") {
            clipLeft = Math.max(clipLeft, box.left);
            clipRight = Math.min(clipRight, box.right);
          }
          if (style.overflowY !== "visible") {
            clipTop = Math.max(clipTop, box.top);
            clipBottom = Math.min(clipBottom, box.bottom);
          }
          if (el === root) break;
        }

        const range = document.createRange();
        range.selectNodeContents(node);
        const rects = Array.from(range.getClientRects()).filter((rect) => rect.width > 0 && rect.height > 0);
        if (rects.length === 0) {
          issues.push(`text "${text}" has no visible line rects`);
          continue;
        }

        for (const rect of rects) {
          if (rect.left < clipLeft - 1 || rect.right > clipRight + 1) {
            issues.push(
              `text "${text}" is clipped horizontally (rect=${rect.left.toFixed(1)}..${rect.right.toFixed(1)}, clip=${clipLeft.toFixed(1)}..${clipRight.toFixed(1)})`,
            );
          }
          if (rect.top < clipTop - 1 || rect.bottom > clipBottom + 1) {
            issues.push(
              `text "${text}" is clipped vertically (rect=${rect.top.toFixed(1)}..${rect.bottom.toFixed(1)}, clip=${clipTop.toFixed(1)}..${clipBottom.toFixed(1)})`,
            );
          }
          if (rect.right > hostRight + 1 || rect.left < hostLeft - 1) {
            issues.push(
              `text "${text}" overflows host container (rect=${rect.left.toFixed(1)}..${rect.right.toFixed(1)}, host=${hostLeft.toFixed(1)}..${hostRight.toFixed(1)})`,
            );
          }
          if (text.includes(expectedName)) {
            nameVisibleWidth += Math.max(0, Math.min(rect.right, clipRight) - Math.max(rect.left, clipLeft));
          }
        }

        if (parent.scrollWidth > parent.clientWidth + 1) {
          issues.push(
            `element for "${text}" overflows horizontally (scrollWidth=${parent.scrollWidth}, clientWidth=${parent.clientWidth})`,
          );
        }
      }

      if (rootRect.right > hostRight + 1 || rootRect.left < hostLeft - 1) {
        issues.push(
          `person container overflows host (person=${rootRect.left.toFixed(1)}..${rootRect.right.toFixed(1)}, host=${hostLeft.toFixed(1)}..${hostRight.toFixed(1)})`,
        );
      }
      if (root.scrollWidth > root.clientWidth + 1) {
        issues.push(`person element has internal overflow (scrollWidth=${root.scrollWidth}, clientWidth=${root.clientWidth})`);
      }

      return { issues, nameVisibleWidth };
    },
    { hostLeft: hostBox.x, hostRight: hostBox.x + hostBox.width, expectedName: name },
  );

  expect(audit.nameVisibleWidth, `expected visible width for "${name}"`).toBeGreaterThan(0);
  expect(audit.issues, `unexpected clipping or overflow for "${name}"`).toEqual([]);
}

test(
  "inline Person with long secondary text wraps under the name without crushing the name or clipping secondary text",
  { tag: "@narrow" },
  async ({ page }) => {
    const expectNoHorizontalOverflow = async () => {
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow).toBeLessThanOrEqual(0);
    };

    // 1. Periodic FocusedEvidenceRequest (5-column Facts strip at 1440 px) with timestamp secondary text.
    await mockBaseWorkspace(page);
    const periodicControl: Control = {
      id: "17",
      title: "Rotate deployment approval keys",
      objective: "Record quarterly deployment key rotation.",
      scope: "Production deployment repositories",
      ownerMemberId: priya.id,
      owner: priya,
      ownerActive: true,
      applicability: "applicable",
      applicabilityRationale: null,
      nextReviewOn: "2027-03-01",
      createdByMemberId: operator.memberId,
      createdAt: "2026-10-01T08:00:00Z",
      revision: 1,
      revisedByMemberId: operator.memberId,
      revisedBy: priya,
      revisedAt: "2026-10-01T08:00:00Z",
    };
    const periodicRequest: EvidenceRequest = {
      id: "25",
      controlId: periodicControl.id,
      controlRevision: periodicControl.revision,
      controlTitle: periodicControl.title,
      prompt: "Upload the signed Q4 deployment key rotation log.",
      assigneeMemberId: daniel.id,
      assignee: daniel,
      assigneeActive: true,
      dueOn: "2026-12-20",
      requestedAt: "2026-12-10T22:35:00Z",
      requestedByMemberId: priya.id,
      requestedBy: priya,
      status: "open",
      overdue: false,
      period: {
        start: "2026-10-01",
        end: "2026-12-31",
        reassignedFromMemberId: null,
        covered: false,
      },
      submission: null,
    };

    await page.route("**/api/controls/17/revisions", (route) =>
      route.fulfill({ json: { access: operator, revisions: [periodicControl], nextBefore: null } }),
    );
    await page.route("**/api/controls/17/evidence-requests/25", (route) =>
      route.fulfill({ json: { access: operator, request: periodicRequest } }),
    );

    await page.goto("/controls?control=17&request=25");
    const requestRegion = page.getByRole("region", { name: periodicRequest.prompt, exact: true });
    await expect(requestRegion).toBeVisible();
    const facts = requestRegion.locator("dl").first();
    await expect(facts.getByRole("term")).toHaveText(["Status", "Control", "Assignee", "Requested", "Period"]);
    const requestedFact = facts.getByRole("definition").nth(3);
    const requestedPerson = requestedFact.locator(".oc-person");
    await expectPersonAndSecondaryUnclipped(
      requestedPerson,
      requestedFact,
      priya.displayName,
      ["10 Dec 2026,", "22:35 UTC"],
    );
    await expectNoHorizontalOverflow();

    // 2. Audit engagement Feedback ledger author and Audit team rows (multi-part secondary lines, tight at 360 px).
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/nonconformities*", (route) =>
      route.fulfill({ json: { access: auditOperator, nonconformities: [], total: 0, nextBefore: null } }),
    );

    const world = northwindWorld();
    world.reviewers["eng-1"] = [
      reviewerRecord(auditPriya.memberId, "Priya Shah", { lead: true, signedIn: false }),
      reviewerRecord(auditMina.memberId, "Mina Kaya", {
        removedAt: "2026-10-20T11:00:00Z",
        removedByDisplayName: "Alexandra Konstantinopoulou",
      }),
    ];
    await mockOperatorWorld(page, world);
    const feedbackEntry: components["schemas"]["AuditFeedbackEvent"] = {
      id: "91",
      kind: "disposition",
      selection: { kind: "check", checkId: "check-1", evidenceRevisionDigest: auditDigest },
      followUpId: null,
      disposition: "exception_noted",
      message: "Production change ticket lacked a second reviewer sign-off.",
      authorMemberId: auditPriya.memberId,
      author: person(auditPriya.memberId, "Priya Shah"),
      authorDisplayName: "Priya Shah",
      authorRole: "reviewer",
      recordedAt: "2026-12-10T22:35:00Z",
    };
    await page.route("**/api/audit-engagements/eng-1/feedback*", (route) =>
      route.fulfill({ json: { access: auditOperator, entries: [feedbackEntry], nextBefore: null } }),
    );

    const openEngagementSection = async (sectionLabel: string | RegExp) => {
      await page
        .getByRole("navigation", { name: "Audit engagement sections", exact: true })
        .getByRole("link", { name: sectionLabel, exact: true })
        .click();
    };

    await page.goto("/?view=engagements&engagement=eng-1");
    await expect(page.getByRole("region", { name: "Overview", exact: true })).toBeVisible();

    await openEngagementSection("Audit team");
    const teamRegion = page.getByRole("region", { name: "Audit team" });
    await expect(teamRegion).toBeVisible();
    const invitedTeamRow = teamRegion.getByRole("listitem").filter({ hasText: "Priya Shah" });
    await expectPersonAndSecondaryUnclipped(
      invitedTeamRow.locator(".oc-person"),
      invitedTeamRow,
      "Priya Shah",
      ["Lead", "Invited, not signed in yet"],
    );
    // The reviewer's facts are separate items: copying or reading the row gives no "·" between them.
    const invitedTeamPerson = invitedTeamRow.locator(".oc-person").first();
    const teamCopy = await selectElementText(invitedTeamPerson);
    expect(teamCopy).toContain("Lead");
    expect(teamCopy).toContain("Invited, not signed in yet");
    expect(teamCopy).not.toContain("·");
    expect(await invitedTeamPerson.ariaSnapshot()).not.toContain("·");
    const removedTeamRow = teamRegion.getByRole("listitem").filter({ hasText: "Mina Kaya" });
    await expectPersonAndSecondaryUnclipped(
      removedTeamRow.locator(".oc-person"),
      removedTeamRow,
      "Mina Kaya",
      ["Removed on", "20 Oct 2026", "by Alexandra Konstantinopoulou"],
    );
    await expectNoHorizontalOverflow();

    await openEngagementSection(/^Feedback/);
    const feedbackRegion = page.getByRole("region", { name: "Reviewer feedback" });
    await expect(feedbackRegion).toBeVisible();
    const feedbackRow = feedbackRegion.getByRole("listitem").first();
    // IAN-857 Addendum 1: feedback list rows keep the meta line on one truncated line with intact
    // "·" separators between author name and role, and full metadata exposed via hover title.
    const feedbackAuthor = feedbackRow.getByText("Priya Shah");
    await expect(feedbackAuthor).toBeVisible();
    const feedbackMetaLayout = await feedbackRow.evaluate((row) => {
      // The role, the time and the item are separate facts, so the line holds no "·" of its own.
      const secondarySpan = [...row.querySelectorAll(".oc-fact")].find((el) => el.textContent?.trim() === "Reviewer");
      const lineBox = secondarySpan?.parentElement ?? null;
      const metaContainer = lineBox?.closest<HTMLElement>("[title]") ?? null;
      const secondaryBefore = secondarySpan ? getComputedStyle(secondarySpan, "::before").content : "";
      const lineRect = lineBox?.getBoundingClientRect() ?? null;
      return {
        foundSecondary: Boolean(secondarySpan),
        secondaryBefore,
        lineHeight: lineRect ? Math.round(lineRect.height) : 0,
        whiteSpace: lineBox ? getComputedStyle(lineBox).whiteSpace : "",
        textOverflow: lineBox ? getComputedStyle(lineBox).textOverflow : "",
        lineFitsRow: lineRect ? lineRect.right <= row.getBoundingClientRect().right + 1 : false,
        title: metaContainer?.getAttribute("title") ?? "",
      };
    });
    expect(feedbackMetaLayout.foundSecondary).toBe(true);
    expect(feedbackMetaLayout.secondaryBefore).toContain("·");
    expect(feedbackMetaLayout.lineHeight).toBeGreaterThan(0);
    expect(feedbackMetaLayout.lineHeight).toBeLessThanOrEqual(28);
    expect(feedbackMetaLayout.whiteSpace).toBe("nowrap");
    expect(feedbackMetaLayout.textOverflow).toBe("ellipsis");
    expect(feedbackMetaLayout.lineFitsRow).toBe(true);
    expect(feedbackMetaLayout.title).toMatch(
      /Priya Shah · Reviewer · 10 Dec 2026, 22:35 UTC · Production change approval/,
    );
    // Copying the author's line gives the role, the time and the item without a "·" of its own.
    const feedbackPerson = feedbackRow.locator(".oc-person").first();
    const feedbackCopy = await selectElementText(feedbackPerson);
    expect(feedbackCopy).toContain("Reviewer");
    expect(feedbackCopy).toContain("Production change approval");
    expect(feedbackCopy).not.toContain("·");
    expect(await feedbackPerson.ariaSnapshot()).not.toContain("·");
    await expectNoHorizontalOverflow();
  },
);
