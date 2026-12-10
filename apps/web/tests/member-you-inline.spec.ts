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

type TextBox = { left: number; right: number; top: number; bottom: number; height: number };

/** Measures the rendered bounding boxes of exact text substrings inside a container using Range rects. */
async function measureTextOrder(
  container: Locator,
  labels: readonly string[],
): Promise<Array<TextBox | null>> {
  return container.evaluate((root, wanted) => {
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
        const rect = range.getBoundingClientRect();
        if (rect.width === 0 && rect.height === 0) continue;
        return {
          left: rect.left,
          right: rect.right,
          top: rect.top,
          bottom: rect.bottom,
          height: rect.height,
        };
      }
      return null;
    });
  }, labels);
}

/** Asserts that each label in `labels` sits left-to-right on the same visual line with no literal "·" in selection or ARIA. */
async function expectOneLineWithoutLiteralSeparator(
  container: Locator,
  labels: readonly string[],
) {
  const boxes = await measureTextOrder(container, labels);
  for (let i = 0; i < labels.length; i += 1) {
    expect(boxes[i], `expected rendered text box for ${labels[i]}`).not.toBeNull();
  }
  const first = boxes[0]!;
  for (let i = 1; i < boxes.length; i += 1) {
    const prev = boxes[i - 1]!;
    const curr = boxes[i]!;
    expect(curr.left, `${labels[i]} should sit to the right of ${labels[i - 1]}`).toBeGreaterThanOrEqual(prev.right - 1);
    expect(curr.top, `${labels[i]} should share a line with ${labels[0]}`).toBeLessThan(first.bottom);
    expect(curr.bottom, `${labels[i]} should share a line with ${labels[0]}`).toBeGreaterThan(first.top);
  }

  const selected = await selectElementText(container);
  for (const label of labels) {
    expect(selected).toContain(label);
  }
  expect(selected).not.toContain("·");
  expect(await container.textContent()).not.toContain("·");
  expect(await container.ariaSnapshot()).not.toContain("·");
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
      : unnamedRow.getByRole("cell").first();
    await expect(unnamedTarget).toBeVisible();
    await expectOneLineWithoutLiteralSeparator(unnamedTarget, ["Unknown member", "Member", "You"]);
    await expect(unnamedTarget.locator(".oc-person-text .oc-fact")).toHaveCount(2);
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
    expect(await ownerCell.ariaSnapshot()).not.toContain("·");
  },
);
