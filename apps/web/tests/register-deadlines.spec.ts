import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup, WorkItem, WorkKind } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const priya = person(operator.memberId, "Priya Shah");

const REGISTER_WORK_KINDS: readonly WorkKind[] = [
  "processing_activity",
  "data_subject_request",
  "vulnerability",
  "change_record",
  "security_incident",
  "incident_follow_up",
];

const REGISTER_WORK_ACTIONS = [
  "open_processing_activity",
  "open_data_subject_request",
  "open_vulnerability",
  "open_change_record",
  "open_incident",
  "open_incident_follow_up",
] as const;

function overviewFor(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 1,
    passed: 1,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 1,
    latestCheckedAt: "2026-12-03T09:00:00Z",
    recentChecks: [
      {
        id: "chk-1",
        title: "Change approval",
        repository: "northwind/payments",
        checkedAt: "2026-12-03T09:00:00Z",
        status: "passed",
      },
    ],
  };
}

function workItem(
  overrides: Partial<WorkItem> & Pick<WorkItem, "kind" | "primaryAction" | "id" | "title">,
): WorkItem {
  return {
    parentId: null,
    revision: null,
    checkId: null,
    evidenceRevisionDigest: null,
    detail: null,
    dueOn: null,
    waitingSince: null,
    count: 1,
    ...overrides,
  };
}

function group(items: WorkItem[]): WorkGroup {
  return { total: items.length, items, nextCursor: null };
}

const emptyGroup = group([]);

const registerQueue: MyWork = {
  access: operator,
  asOf: "2026-12-03T09:15:00Z",
  dueSoonDays: 7,
  asked: [...REGISTER_WORK_KINDS],
  groups: {
    overdue: group([
      workItem({
        kind: "processing_activity",
        primaryAction: "open_processing_activity",
        id: "11",
        revision: 2,
        title: "Customer billing ledger processing",
        dueOn: "2026-11-29",
      }),
      workItem({
        kind: "data_subject_request",
        primaryAction: "open_data_subject_request",
        id: "22",
        title: "DSR-2026-041",
        dueOn: "2026-12-01",
      }),
      workItem({
        kind: "change_record",
        primaryAction: "open_change_record",
        id: "44",
        title: "Emergency firewall egress rule update",
        // Same UTC day as `asOf` when an emergency change approval window already lapsed.
        dueOn: "2026-12-03",
      }),
      workItem({
        kind: "security_incident",
        primaryAction: "open_incident",
        id: "55",
        title: "INC-0012 · Customer export bucket misconfiguration",
        dueOn: "2026-12-02",
      }),
    ]),
    dueSoon: group([
      workItem({
        kind: "vulnerability",
        primaryAction: "open_vulnerability",
        id: "33",
        title: "Upgrade OpenSSL on billing gateway",
        detail: "CVE-2026-4410",
        dueOn: "2026-12-06",
      }),
      workItem({
        kind: "incident_follow_up",
        primaryAction: "open_incident_follow_up",
        id: "91",
        parentId: "55",
        title: "INC-0012 · Rotate storage signing credentials",
        detail: "Customer export bucket misconfiguration",
        dueOn: "2026-12-07",
      }),
    ]),
    upcoming: emptyGroup,
    waiting: emptyGroup,
    noDate: group([
      workItem({
        kind: "incident_follow_up",
        primaryAction: "open_incident_follow_up",
        id: "92",
        parentId: "56",
        title: "INC-0013 · Document incident escalation runbook",
        detail: "Webhook replay outage",
      }),
    ]),
  },
};

const expectedRowRoutes: ReadonlyArray<{
  title: string;
  href: string;
  dueOn?: string;
  detail?: string;
}> = [
  {
    title: "Customer billing ledger processing",
    href: "/processing-activities/11",
    dueOn: "2026-11-29",
  },
  {
    title: "DSR-2026-041",
    href: "/data-subject-requests?request=22",
    dueOn: "2026-12-01",
  },
  {
    title: "Upgrade OpenSSL on billing gateway",
    href: "/vulnerabilities/33",
    dueOn: "2026-12-06",
    detail: "CVE-2026-4410",
  },
  {
    title: "Emergency firewall egress rule update",
    href: "/changes/44",
    dueOn: "2026-12-03",
  },
  {
    title: "INC-0012 · Customer export bucket misconfiguration",
    href: "/incidents/55?tab=breach",
    dueOn: "2026-12-02",
  },
  {
    title: "INC-0012 · Rotate storage signing credentials",
    href: "/incidents/55?tab=details",
    dueOn: "2026-12-07",
  },
  {
    title: "INC-0013 · Document incident escalation runbook",
    href: "/incidents/56?tab=details",
  },
];

function isWide(page: Page) {
  return (page.viewportSize()?.width ?? 1440) >= 640;
}

async function expectNoHorizontalOverflow(page: Page) {
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
}

async function expectRowRoutes(page: Page, container: Locator) {
  const wide = isWide(page);
  for (const entry of expectedRowRoutes) {
    const row = container.getByRole("row").filter({ hasText: entry.title });
    await expect(row).toHaveCount(1);
    const matchingLinks = row.locator(`a[href="${entry.href}"]`);
    // Desktop rows link both the title and the action button; narrow rows keep a single action link.
    await expect(matchingLinks).toHaveCount(wide ? 2 : 1);
    if (!wide) {
      await expect(row.locator("a, button")).toHaveCount(1);
      const box = await matchingLinks.first().boundingBox();
      expect(box?.height ?? 0).toBeGreaterThanOrEqual(44);
    }
    if (entry.dueOn) {
      await expect(row.locator(`time[datetime="${entry.dueOn}"]`)).toBeVisible();
    }
    if (entry.detail) {
      await expect(row).toContainText(entry.detail);
    }
  }
  for (const slug of [...REGISTER_WORK_KINDS, ...REGISTER_WORK_ACTIONS]) {
    await expect(container.getByText(slug, { exact: true })).toHaveCount(0);
  }
  await expect(container.getByText(/\b0 days late\b/)).toHaveCount(0);
  await expect(container.getByText(/\d{4}-\d{2}-\d{2}/)).toHaveCount(0);
}

async function routeWorkspace(page: Page, myWork: MyWork) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: myWork }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access: operator, packs: [] } }));
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events: [], nextBefore: null },
  }));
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
}

function activityEvent(id: string, kind: string, extra: Record<string, unknown> = {}) {
  return {
    id,
    kind,
    memberId: priya.id,
    member: priya,
    actor: null,
    previousMember: null,
    reviewer: null,
    recordedAt: "2026-12-03T09:10:00Z",
    checkId: null,
    externalFindingId: null,
    auditEngagementId: null,
    auditItemId: null,
    controlId: null,
    controlRevision: null,
    ...extra,
  };
}

test(
  "My work lists due, overdue, and undated items from all five registers and incident follow-ups with record links",
  { tag: "@narrow" },
  async ({ page }) => {
    await routeWorkspace(page, registerQueue);
    await page.goto("/my-work");

    const main = page.getByRole("main");
    await expect(main.getByRole("row").filter({ has: page.getByRole("cell") })).toHaveCount(expectedRowRoutes.length);
    await expectRowRoutes(page, main);
    await expectNoHorizontalOverflow(page);

    const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
    expect(scan.violations.map(({ id }) => id)).toEqual([]);
  },
);

test(
  "Home renders due and overdue items from all five registers and incident follow-ups in Needs attention with record links",
  { tag: "@narrow" },
  async ({ page }) => {
    await routeWorkspace(page, registerQueue);
    await page.goto("/");

    const queue = page.getByRole("region", { name: "Needs attention", exact: true });
    await expect(queue.getByRole("row").filter({ has: page.getByRole("cell") })).toHaveCount(expectedRowRoutes.length);
    await expectRowRoutes(page, queue);
    await expectNoHorizontalOverflow(page);

    const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
    expect(scan.violations.map(({ id }) => id)).toEqual([]);
  },
);

test(
  "Activity names events from all six registers without raw slugs or generic Audit item placeholders and links to each register",
  { tag: "@narrow" },
  async ({ page }) => {
    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/members*", (route) => route.fulfill({
      json: { access: operator, signInMethod: "accessCode", nextAfter: null, members: [] },
    }));

    const events = [
      activityEvent("509", "processing_activity_created", { auditItemId: "11" }),
      activityEvent("508", "dsr_created", { auditItemId: "22", dsrRef: "DSR-2026-041" }),
      activityEvent("507", "vulnerability_created", {
        vulnerabilityId: "33",
        vulnerabilityTitle: "Upgrade OpenSSL on billing gateway",
      }),
      activityEvent("506", "change_record_implemented"),
      activityEvent("505", "incident_created", {
        incidentId: "55",
        incidentTitle: "Customer export bucket misconfiguration",
      }),
      activityEvent("504", "audit_incident_read", {
        incidentId: "55",
        incidentTitle: "Customer export bucket misconfiguration",
        auditEngagementId: "eng-1",
        auditEngagementTitle: "2026 SOC 2",
        auditItemId: "55",
      }),
      activityEvent("503", "internal_audit_created", {
        auditItemId: "61",
        internalAuditTitle: "Q4 internal ISMS audit",
      }),
      activityEvent("502", "management_review_completed", {
        auditItemId: "62",
        managementReviewTitle: "Q4 management review",
      }),
      activityEvent("501", "nonconformity_created", {
        auditItemId: "63",
        nonconformityTitle: "Missing MFA on staging bastion",
      }),
    ];

    await page.route(/\/api\/workspace\/activity(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, events, nextBefore: null },
    }));

    await page.goto("/activity?reads=include");

    const table = page.getByRole("table", { name: "Activity events", exact: true });
    const rows = table.getByRole("row").filter({ has: page.getByRole("cell") });
    await expect(rows).toHaveCount(events.length);

    // Every event renders a plain label (never fallback copy or raw snake_case slugs) and never "Audit item".
    await expect(table.getByText("Recorded activity")).toHaveCount(0);
    await expect(table.getByText(/\bAudit item\b/)).toHaveCount(0);
    for (const event of events) {
      await expect(table.getByText(event.kind, { exact: true })).toHaveCount(0);
    }

    const expectedRecordLinks = [
      "/processing-activities/11",
      "/data-subject-requests?request=22",
      "/vulnerabilities/33",
      "/changes",
      "/incidents/55",
      "/internal-audits?section=audits&audit=61",
      "/internal-audits?section=reviews&review=62",
      "/internal-audits?section=corrective-actions&nonconformity=63",
    ];
    for (const href of expectedRecordLinks) {
      await expect(table.locator(`a[href="${href}"]`).first()).toBeVisible();
    }

    // Opening the processing activity event peek offers a direct link to the processing activity record.
    await table.locator('a[href*="peek=509"]').click();
    const peek = page.getByRole("dialog");
    await expect(peek).toBeVisible();
    await expect(peek.locator('a[href="/processing-activities/11"]').first()).toBeVisible();
    await expect(peek.getByText(/\bAudit item\b/)).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(peek).toBeHidden();

    await expectNoHorizontalOverflow(page);
    const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
    expect(scan.violations.map(({ id }) => id)).toEqual([]);
  },
);
