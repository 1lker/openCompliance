import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { ChangeRecord, ChangeSettings } from "../src/change-records/types";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkScope } from "../src/my-work/transport";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";

type Risk = components["schemas"]["ProgramRisk"];
type Policy = components["schemas"]["PolicySummary"];
type PolicyRevision = components["schemas"]["PolicyRevision"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};
const betaOperator: WorkspaceAccess = {
  workspaceId: "beta",
  memberId: "priya-shah",
  role: "operator",
};
const participant: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "participant",
};
const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};
const priya = person("priya-shah", "Priya Shah");
const marco = person("marco-alvarez", "Marco Alvarez");

const initialRisk: Risk = {
  id: "29",
  title: "Restore job can miss its window",
  riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: priya,
  scopeEntries: [],
  likelihood: "medium",
  impact: "high",
  treatment: null,
  exceptions: [],
  createdAt: "2026-12-01T10:11:12Z",
  createdByMemberId: "priya-shah",
  createdBy: priya,
  revision: 1,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: "priya-shah",
  revisedBy: priya,
  acceptance: null,
  ownerAcceptance: null,
};

const refreshedRisk: Risk = {
  ...initialRisk,
  title: "Restore job misses recovery window",
  revision: 2,
  revisedAt: "2026-12-02T10:11:12Z",
};

const betaRisk: Risk = {
  ...initialRisk,
  id: "88",
  title: "Beta workspace vendor outage",
  riskStatement: "Primary region outage delays settlements.",
};

const samplePolicy: Policy = {
  id: "49",
  title: "Backup and recovery policy",
  currentRevision: 1,
  currentState: "in_force",
  latestPublishedRevision: 1,
  lastPublishedAt: "2026-12-01T09:00:00Z",
  createdAt: "2026-12-01T08:00:00Z",
  createdByMemberId: "priya-shah",
  createdBy: priya,
  ownerMemberId: "priya-shah",
  owner: priya,
  reviewIntervalMonths: 12,
  inForceRevision: 1,
  effectiveFrom: "2026-12-01",
  nextReviewOn: "2027-12-01",
  reviewDue: false,
  retiredAt: null,
};

const samplePolicyRevision: PolicyRevision = {
  policyId: "49",
  revision: 1,
  title: samplePolicy.title,
  state: "in_force",
  change: null,
  content: "Backups run nightly and are tested quarterly.",
  createdAt: "2026-12-01T08:00:00Z",
  createdByMemberId: "priya-shah",
  createdBy: priya,
  submission: {
    submittedAt: "2026-12-01T08:30:00Z",
    submittedByMemberId: "priya-shah",
    submittedBy: priya,
  },
  review: {
    decision: "approved",
    reason: "Approved for production workloads.",
    reviewedAt: "2026-12-01T09:00:00Z",
    reviewedByMemberId: "priya-shah",
    reviewedBy: priya,
    singleOperator: true,
  },
  publication: {
    publishedAt: "2026-12-01T09:00:00Z",
    publishedByMemberId: "priya-shah",
    publishedBy: priya,
    effectiveFrom: "2026-12-01",
    nextReviewOn: "2027-12-01",
    supersedesRevision: null,
    approvalRecorded: true,
  },
};

const defaultChangeSettings: ChangeSettings = {
  emergencyApprovalWindowHours: null,
  updatedAt: null,
  updatedBy: null,
};

const sampledChange: ChangeRecord = {
  id: "101",
  title: "Update production egress firewall allowlist",
  description: "Open TCP 443 to payment processor webhook endpoints.",
  systemScopeEntryId: "12",
  systemName: "Payments production VPC",
  systemKind: "environment",
  category: "cloud-console-and-iam",
  changeType: "normal",
  state: "implemented_without_approval",
  implementedWithoutApproval: true,
  requesterMemberId: marco.id,
  requester: marco,
  plannedAt: "2026-12-03T10:00:00Z",
  actualAt: "2026-12-03T10:15:00Z",
  riskImpactNote: "Touches production egress firewall rules.",
  testingNote: "Verified syntax in staging.",
  rollbackPlan: "Restore prior security group baseline.",
  linkedTicketRef: "OPS-412",
  checklist: [true, true, true, false, true, false],
  source: "manual",
  sourceName: null,
  importedAt: null,
  externalRef: null,
  submittedAt: "2026-12-03T09:00:00Z",
  submittedBy: marco,
  approvedAt: null,
  approvedBy: null,
  approvalNote: null,
  rejectedAt: null,
  rejectedBy: null,
  rejectionReason: null,
  implementedAt: "2026-12-03T10:20:00Z",
  implementedBy: priya,
  outcome: "successful",
  implementationNotes: "Applied during webhook cutover.",
  closedAt: null,
  closedBy: null,
  closureNote: null,
  emergencyApprovalWindowHours: null,
  emergencyApprovalDueAt: null,
  emergencyApprovalStatus: "not_applicable",
  evidenceDocumentCount: 0,
  createdAt: "2026-12-03T08:45:00Z",
  updatedAt: "2026-12-03T10:20:00Z",
};

const sampleAuditCore = {
  id: "11",
  revision: 1,
  title: "Q4 access control internal audit",
  scope: "Production identity and privileged access workflows",
  criteria: "ISO/IEC 27001:2022 Annex A.5",
  frameworkCodes: ["iso-iec-27001:2022"],
  plannedDate: "2026-12-20",
  status: "in_progress",
  auditorMemberId: priya.id,
  auditor: priya,
  auditorName: priya.displayName,
  auditorAffiliation: "Internal quality assurance",
  independenceNote: "Auditor does not own audited controls.",
  independenceConflictControlIds: [],
  independenceConflictReason: null,
  independenceAcknowledgedBy: null,
  independenceAcknowledgedAt: null,
  testingGuardrails: "Read-only sample verification.",
  auditDate: null,
  areasCovered: null,
  evidenceReviewed: null,
  summary: null,
  completedBy: null,
  completedAt: null,
  revisedBy: priya,
  revisedAt: "2026-12-01T10:00:00Z",
};

const sampleAuditSummary = {
  ...sampleAuditCore,
  overdue: false,
  revisedByMemberId: priya.id,
  createdByMemberId: priya.id,
  createdAt: "2026-12-01T10:00:00Z",
  findingsCount: 0,
};

const sampleAuditDetail = {
  ...sampleAuditSummary,
  revisionCount: 1,
  auditedControls: [
    { id: "12", title: "Quarterly access review", ownerMemberId: priya.id, owner: priya, independenceConflict: false },
  ],
  scopeEntries: [{ id: "1", name: "Core production platform" }],
  findings: [],
};

const sampleControl: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-12",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: priya.id,
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: priya.id,
  revisedAt: "2026-12-02T12:00:00Z",
};

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

function workspaceNav(page: Page) {
  return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
}

test(
  "returning to a loaded register keeps its rows visible with no skeleton while its refresh is held back",
  async ({ page }) => {
    let riskReads = 0;
    let holdRiskRefresh = false;
    const refreshRequested = deferred();
    const releaseRefresh = deferred();

    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
    await page.route(/\/api\/program\/risks(?:\?|$)/, async (route) => {
      riskReads += 1;
      if (holdRiskRefresh) {
        refreshRequested.resolve();
        await releaseRefresh.promise;
        return route.fulfill({ json: { access: operator, risks: [refreshedRisk], nextBefore: null } });
      }
      return route.fulfill({ json: { access: operator, risks: [initialRisk], nextBefore: null } });
    });
    await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, required: [], notAdopted: [], nextAfter: null } }),
    );
    await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, policies: [samplePolicy], nextBefore: null } }),
    );

    // 1. Visit Risk register and wait for its rows to load.
    await page.goto("/risk-register");
    const riskTable = page.getByRole("table", { name: "Recorded risks" });
    await expect(riskTable).toContainText(initialRisk.title);
    expect(riskReads).toBe(1);

    // 2. Navigate away to Policies so Risk register unmounts while its data remains in the query cache.
    await workspaceNav(page).getByRole("link", { name: "Policies", exact: true }).click();
    await expect(page).toHaveURL("/policies");
    await expect(page.getByRole("table", { name: "Policies" })).toContainText(samplePolicy.title);

    // 3. Hold the background refresh for Risk register, watch the main landmark for any skeleton, and return.
    holdRiskRefresh = true;
    await page.evaluate(() => {
      const globalState = window as unknown as { __ocSkeletonFlashes?: number; __stopWatch?: () => void };
      globalState.__stopWatch?.();
      globalState.__ocSkeletonFlashes = 0;
      const check = () => {
        const main = document.querySelector('[role="main"], main');
        if (!main) return;
        const hasSkeleton = main.querySelector('[class*="skeleton"], [class*="Skeleton"], .oc-skeleton-row') !== null;
        const hasBusyPending = Array.from(main.querySelectorAll('[aria-busy="true"]'))
          .some((el) => el.tagName !== "TABLE");
        if (hasSkeleton || hasBusyPending) {
          globalState.__ocSkeletonFlashes = (globalState.__ocSkeletonFlashes ?? 0) + 1;
        }
      };
      const observer = new MutationObserver(check);
      observer.observe(document.body, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ["aria-busy", "class"],
      });
      globalState.__stopWatch = () => observer.disconnect();
    });

    try {
      await workspaceNav(page).getByRole("link", { name: "Risks", exact: true }).click();
      await expect(page).toHaveURL("/risk-register");
      await refreshRequested.promise;

      // Cached rows stay on screen immediately while the refresh is still held back, with zero skeleton in between.
      await expect(riskTable).toContainText(initialRisk.title);
      const flashesWhileHeld = await page.evaluate(() => {
        const globalState = window as unknown as { __ocSkeletonFlashes?: number };
        return globalState.__ocSkeletonFlashes ?? 0;
      });
      expect(flashesWhileHeld).toBe(0);
    } finally {
      releaseRefresh.resolve();
    }

    // 4. Once the refresh settles, updated rows appear in place with still zero skeleton flashes.
    await expect(riskTable).toContainText(refreshedRisk.title);
    const totalFlashes = await page.evaluate(() => {
      const globalState = window as unknown as { __ocSkeletonFlashes?: number; __stopWatch?: () => void };
      globalState.__stopWatch?.();
      return globalState.__ocSkeletonFlashes ?? 0;
    });
    expect(totalFlashes).toBe(0);
    expect(riskReads).toBeGreaterThanOrEqual(2);
  },
);

test(
  "background session revalidation discards cached rows on auth or scope changes and blocks external roles and record URLs",
  async ({ page }) => {
    type SessionOutcome =
      | { kind: "json"; access: WorkspaceAccess }
      | { kind: "status"; status: 401 | 403 };

    let currentSession: SessionOutcome = { kind: "json", access: operator };
    let sessionGate: { requested: ReturnType<typeof deferred>; release: ReturnType<typeof deferred> } | null = null;
    let holdRisks: ReturnType<typeof deferred> | null = null;
    let activeWorkspace: "northwind" | "beta" = "northwind";

    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/session", async (route) => {
      if (sessionGate) {
        const gate = sessionGate;
        gate.requested.resolve();
        await gate.release.promise;
      }
      if (currentSession.kind === "status") {
        return route.fulfill({
          status: currentSession.status,
          json: { error: currentSession.status === 401 ? "sign_in_required" : "access_denied" },
        });
      }
      return route.fulfill({ json: currentSession.access });
    });
    await page.route(/\/api\/program\/risks(?:\?|$)/, async (route) => {
      if (holdRisks) {
        await holdRisks.promise;
      }
      if (activeWorkspace === "beta") {
        return route.fulfill({ json: { access: betaOperator, risks: [betaRisk], nextBefore: null } });
      }
      return route.fulfill({ json: { access: operator, risks: [initialRisk], nextBefore: null } });
    });
    await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: activeWorkspace === "beta" ? betaOperator : operator,
          required: [],
          notAdopted: [],
          nextAfter: null,
        },
      }),
    );
    await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: activeWorkspace === "beta" ? betaOperator : operator,
          policies: activeWorkspace === "beta" ? [] : [samplePolicy],
          nextBefore: null,
        },
      }),
    );

    async function revisitCachedRisksWithHeldSession() {
      currentSession = { kind: "json", access: operator };
      activeWorkspace = "northwind";
      sessionGate = null;
      holdRisks = null;

      await page.goto("/risk-register");
      const riskTable = page.getByRole("table", { name: "Recorded risks" });
      await expect(riskTable).toContainText(initialRisk.title);

      await workspaceNav(page).getByRole("link", { name: "Policies", exact: true }).click();
      await expect(page).toHaveURL("/policies");
      await expect(page.getByRole("table", { name: "Policies" })).toContainText(samplePolicy.title);

      const gate = { requested: deferred(), release: deferred() };
      const riskHold = deferred();
      sessionGate = gate;
      holdRisks = riskHold;

      await workspaceNav(page).getByRole("link", { name: "Risks", exact: true }).click();
      await expect(page).toHaveURL("/risk-register");
      await gate.requested.promise;
      await expect(riskTable).toContainText(initialRisk.title);
      return { gate, riskHold };
    }

    // 1. After background 401, cached rows disappear and sign-in shows.
    {
      const { gate, riskHold } = await revisitCachedRisksWithHeldSession();
      currentSession = { kind: "status", status: 401 };
      sessionGate = null;
      gate.release.resolve();
      await expect(page.getByRole("heading", { name: "Sign in to view risks" })).toBeVisible();
      await expect(page.getByText(initialRisk.title)).toHaveCount(0);
      riskHold.resolve();
    }

    // 2. After background 403, cached rows disappear and denied shows.
    {
      const { gate, riskHold } = await revisitCachedRisksWithHeldSession();
      currentSession = { kind: "status", status: 403 };
      sessionGate = null;
      gate.release.resolve();
      await expect(page.getByRole("heading", { name: "Workspace access unavailable" })).toBeVisible();
      await expect(page.getByText(initialRisk.title)).toHaveCount(0);
      riskHold.resolve();
    }

    // 3. After downgrade to participant, cached rows disappear and View unavailable shows.
    {
      const { gate, riskHold } = await revisitCachedRisksWithHeldSession();
      currentSession = { kind: "json", access: participant };
      sessionGate = null;
      gate.release.resolve();
      await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
      await expect(page.getByText(initialRisk.title)).toHaveCount(0);
      riskHold.resolve();
    }

    // 4. After workspace switch to beta, northwind rows disappear, beta rows show, and prior scopes are cleared.
    {
      const { gate, riskHold } = await revisitCachedRisksWithHeldSession();
      activeWorkspace = "beta";
      currentSession = { kind: "json", access: betaOperator };
      sessionGate = null;
      holdRisks = null;
      gate.release.resolve();
      riskHold.resolve();

      const riskTable = page.getByRole("table", { name: "Recorded risks" });
      await expect(riskTable).toContainText(betaRisk.title);
      await expect(page.getByText(initialRisk.title)).toHaveCount(0);

      // Navigating to Policies under beta must not reuse northwind's verified scope or cached policy row.
      const betaPolicyGate = { requested: deferred(), release: deferred() };
      sessionGate = betaPolicyGate;
      await workspaceNav(page).getByRole("link", { name: "Policies", exact: true }).click();
      await betaPolicyGate.requested.promise;
      await expect(page.getByText(samplePolicy.title)).toHaveCount(0);
      sessionGate = null;
      betaPolicyGate.release.resolve();
      await expect(page.getByRole("heading", { name: "Policies", level: 1, exact: true })).toBeVisible();
      await expect(page.getByText(samplePolicy.title)).toHaveCount(0);
    }

    // 5. External grant-scoped role (reviewer) always blocks behind session verification when returning to /changes.
    {
      let changesReads = 0;
      await page.route(/\/api\/changes(?:\?|$)/, (route) => {
        changesReads += 1;
        return route.fulfill({
          json: {
            access: reviewer,
            changes: [sampledChange],
            total: 1,
            nextAfter: null,
            settings: defaultChangeSettings,
          },
        });
      });
      await page.route("**/api/my-work", (route) =>
        route.fulfill({
          json: {
            access: reviewer,
            asOf: "2026-12-03T09:15:00Z",
            dueSoonDays: 7,
            asked: ["engagement"],
            groups: {
              overdue: { total: 0, items: [], nextCursor: null },
              dueSoon: { total: 0, items: [], nextCursor: null },
              upcoming: { total: 0, items: [], nextCursor: null },
              waiting: { total: 0, items: [], nextCursor: null },
              noDate: { total: 0, items: [], nextCursor: null },
            },
          },
        }),
      );

      currentSession = { kind: "json", access: reviewer };
      sessionGate = null;
      await page.goto("/changes");
      await expect(page.getByText(sampledChange.title)).toBeVisible();

      await workspaceNav(page).getByRole("link", { name: "My work", exact: true }).click();
      await expect(page).toHaveURL("/my-work");
      await expect(page.getByRole("heading", { name: "My work", level: 1 })).toBeVisible();

      changesReads = 0;
      await page.evaluate((needle) => {
        const g = window as unknown as { __ocLeakedText?: boolean; __stopLeakWatch?: () => void };
        g.__stopLeakWatch?.();
        g.__ocLeakedText = false;
        const check = () => {
          if (document.body.textContent?.includes(needle)) g.__ocLeakedText = true;
        };
        const observer = new MutationObserver(check);
        observer.observe(document.body, { childList: true, subtree: true, characterData: true });
        g.__stopLeakWatch = () => observer.disconnect();
      }, sampledChange.title);

      const reviewerGate = { requested: deferred(), release: deferred() };
      sessionGate = reviewerGate;
      await workspaceNav(page).getByRole("link", { name: "Changes", exact: true }).click();
      await reviewerGate.requested.promise;
      expect(changesReads).toBe(0);
      await expect(page.getByText(sampledChange.title)).toHaveCount(0);

      currentSession = { kind: "status", status: 401 };
      sessionGate = null;
      reviewerGate.release.resolve();
      await expect(page.getByRole("heading", { name: "Sign in to view changes" })).toBeVisible();
      expect(changesReads).toBe(0);
      const leakedReviewerRow = await page.evaluate(() => {
        const g = window as unknown as { __ocLeakedText?: boolean; __stopLeakWatch?: () => void };
        g.__stopLeakWatch?.();
        return g.__ocLeakedText ?? false;
      });
      expect(leakedReviewerRow).toBe(false);
    }

    // 6. Record/detail URL (/audits/internal?audit=11) blocks behind session verification even after list scope is verified.
    {
      let audit11Reads = 0;
      await page.route("**/api/governance/cadence", (route) =>
        route.fulfill({
          json: {
            access: operator,
            cadence: {
              internalAudit: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
              managementReview: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
              effectivenessCheckDays: null,
              dueSoonDays: 30,
              asOf: "2026-12-06",
              updatedAt: null,
              updatedBy: null,
            },
          },
        }),
      );
      await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
        route.fulfill({
          json: { access: operator, audits: [sampleAuditSummary], total: 1, nextBefore: null },
        }),
      );
      await page.route("**/api/internal-audits/11", (route) => {
        audit11Reads += 1;
        return route.fulfill({ json: { access: operator, audit: sampleAuditDetail } });
      });

      currentSession = { kind: "json", access: operator };
      activeWorkspace = "northwind";
      sessionGate = null;

      await page.goto("/audits/internal");
      await expect(page.getByRole("link", { name: sampleAuditSummary.title })).toBeVisible();
      await page.getByRole("link", { name: sampleAuditSummary.title }).click();
      await page.getByRole("dialog", { name: sampleAuditSummary.title }).getByRole("link", { name: "Open full record" }).click();
      await expect(page).toHaveURL("/audits/internal?audit=11");
      await expect(page.getByText(sampleAuditDetail.scope)).toBeVisible();

      await workspaceNav(page).getByRole("link", { name: "Policies", exact: true }).click();
      await expect(page).toHaveURL("/policies");
      await expect(page.getByRole("table", { name: "Policies" })).toContainText(samplePolicy.title);

      audit11Reads = 0;
      await page.evaluate((needle) => {
        const g = window as unknown as { __ocLeakedDetail?: boolean; __stopDetailWatch?: () => void };
        g.__stopDetailWatch?.();
        g.__ocLeakedDetail = false;
        const check = () => {
          if (document.body.textContent?.includes(needle)) g.__ocLeakedDetail = true;
        };
        const observer = new MutationObserver(check);
        observer.observe(document.body, { childList: true, subtree: true, characterData: true });
        g.__stopDetailWatch = () => observer.disconnect();
      }, sampleAuditDetail.scope);

      const recordGate = { requested: deferred(), release: deferred() };
      sessionGate = recordGate;
      await page.goBack();
      await recordGate.requested.promise;
      expect(audit11Reads).toBe(0);
      await expect(page.getByText(sampleAuditDetail.scope)).toHaveCount(0);

      currentSession = { kind: "status", status: 401 };
      sessionGate = null;
      recordGate.release.resolve();
      await expect(page.getByRole("heading", { name: "Sign in to view internal audits" })).toBeVisible();
      expect(audit11Reads).toBe(0);
      const leakedDetail = await page.evaluate(() => {
        const g = window as unknown as { __ocLeakedDetail?: boolean; __stopDetailWatch?: () => void };
        g.__stopDetailWatch?.();
        return g.__ocLeakedDetail ?? false;
      });
      expect(leakedDetail).toBe(false);
    }
  },
);

test(
  "browser Back keeps Policies focus on the opened row and writes invalidate cached Policies and Controls registers",
  async ({ page }) => {
    await page.clock.install({ time: new Date("2026-12-11T10:00:00Z") });
    let sessionGate: { requested: ReturnType<typeof deferred>; release: ReturnType<typeof deferred> } | null = null;
    const policies: Policy[] = [samplePolicy];
    const newPolicy: Policy = {
      ...samplePolicy,
      id: "77",
      title: "Incident response policy",
      currentRevision: 1,
      currentState: "draft",
      latestPublishedRevision: null,
      lastPublishedAt: null,
      inForceRevision: null,
      effectiveFrom: null,
      nextReviewOn: null,
    };
    const newPolicyRevision: PolicyRevision = {
      ...samplePolicyRevision,
      policyId: "77",
      revision: 1,
      title: newPolicy.title,
      state: "draft",
      content: "Triage security incidents within one hour.",
      submission: null,
      review: null,
      publication: null,
    };

    let currentControl: Control = sampleControl;
    let failControlsRefresh = false;
    let controlsGate: { requested: ReturnType<typeof deferred>; release: ReturnType<typeof deferred> } | null = null;

    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", async (route) => {
      if (sessionGate) {
        const gate = sessionGate;
        gate.requested.resolve();
        await gate.release.promise;
      }
      return route.fulfill({ json: operator });
    });
    await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, required: [], notAdopted: [], nextAfter: null } }),
    );
    await page.route(/\/api\/program\/policies\/templates(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, templates: [] } }),
    );
    await page.route(/\/api\/starter-controls\/library(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, version: 52, note: "", packs: [], entries: [], mappingUpdates: [] } }),
    );
    await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
      if (route.request().method() === "POST") {
        policies.unshift(newPolicy);
        return route.fulfill({ status: 201, json: { access: operator, revision: newPolicyRevision } });
      }
      return route.fulfill({ json: { access: operator, policies: [...policies], nextBefore: null } });
    });
    await page.route("**/api/program/policies/49", (route) =>
      route.fulfill({
        json: {
          access: operator,
          policy: samplePolicy,
          currentRevision: samplePolicyRevision,
          lastPublishedRevision: samplePolicyRevision,
          inForceRevision: samplePolicyRevision,
        },
      }),
    );
    await page.route("**/api/program/policies/77", (route) =>
      route.fulfill({
        json: {
          access: operator,
          policy: newPolicy,
          currentRevision: newPolicyRevision,
          lastPublishedRevision: null,
          inForceRevision: null,
        },
      }),
    );
    await page.route(/\/api\/program\/policies\/\d+\/controls(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
    );
    await page.route(/\/api\/program\/policies\/\d+\/revisions\/\d+\/acknowledgements/, (route) =>
      route.fulfill({ json: { access: operator, assignments: [], nextBefore: null } }),
    );
    await page.route(/\/api\/controls(?:\?|$)/, async (route) => {
      if (controlsGate) {
        const gate = controlsGate;
        gate.requested.resolve();
        await gate.release.promise;
      }
      if (failControlsRefresh) {
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      }
      return route.fulfill({
        json: { access: operator, controls: [currentControl], owners: [priya], nextBefore: null, hasMore: false },
      });
    });
    await page.route(/\/api\/controls\/12\/revisions(?:\?|$)/, (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as { title: string; objective: string; scope: string };
        currentControl = {
          ...currentControl,
          title: body.title,
          objective: body.objective,
          scope: body.scope,
          revision: currentControl.revision + 1,
          revisedAt: "2026-12-11T10:05:00Z",
        };
        return route.fulfill({ status: 201, json: { access: operator, control: currentControl } });
      }
      return route.fulfill({
        json: { access: operator, revisions: [currentControl], nextBefore: null },
      });
    });
    await page.route(/\/api\/controls\/12\/(evidence-links|manual-evidence|prowler-evidence|document-pins|evidence-items|evidence-requests|framework-references|scope-links|policies|reviews|evidence-periods|restore-drills)(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: operator,
          links: [],
          entries: [],
          pins: [],
          items: [],
          requests: [],
          references: [],
          reviews: [],
          periods: [],
          drills: [],
          nextBefore: null,
        },
      }),
    );
    await page.route(/\/api\/assignment-members(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, members: [priya], nextAfter: null } }),
    );

    // 1. Browser Back from /policies/49 to /policies stays gated until verified and restores focus to row 49.
    await page.goto("/policies");
    const policy49Link = page.getByRole("table", { name: "Policies" }).getByRole("link", { name: samplePolicy.title, exact: true });
    await expect(policy49Link).toBeVisible();
    await policy49Link.click();
    await page.getByRole("dialog", { name: samplePolicy.title }).getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page).toHaveURL("/policies/49");
    await expect(page.getByRole("heading", { name: samplePolicy.title, level: 1 })).toBeFocused();

    const backGate = { requested: deferred(), release: deferred() };
    sessionGate = backGate;
    await page.goBack();
    await backGate.requested.promise;
    await expect(policy49Link).toHaveCount(0);
    sessionGate = null;
    backGate.release.resolve();
    await expect(policy49Link).toBeFocused();

    // 2. Creating a policy invalidates the cached list so returning via breadcrumb shows and focuses row 77.
    await page.getByRole("button", { name: "New policy", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "New policy" });
    await drawer.getByLabel("Policy title").fill(newPolicy.title);
    await drawer.getByLabel("Policy text").fill(newPolicyRevision.content);
    await drawer.getByRole("button", { name: "Save draft", exact: true }).click();
    await expect(page).toHaveURL("/policies/77");
    await expect(page.getByRole("heading", { name: newPolicy.title, level: 1 })).toBeFocused();

    await page.getByRole("navigation", { name: "Policy navigation" }).getByRole("link", { name: "Policies", exact: true }).click();
    await expect(page).toHaveURL("/policies");
    // The new draft and the policy in force sit in two groups of the library.
    const policy77Link = page.getByRole("main").getByRole("link", { name: newPolicy.title, exact: true });
    await expect(policy77Link).toBeFocused();

    // 3. Editing a control on /controls/12 invalidates cached Controls rows, and 503 revisit uses cached load time.
    await workspaceNav(page).getByRole("link", { name: "Controls", exact: true }).click();
    await expect(page).toHaveURL("/controls");
    await expect(page.getByRole("link", { name: sampleControl.title })).toBeVisible();

    // Revisit Controls 15 minutes later when refresh fails with 503: stale banner reports 10:00, not 10:15.
    await workspaceNav(page).getByRole("link", { name: "Policies", exact: true }).click();
    await expect(page).toHaveURL("/policies");
    await page.clock.setSystemTime(new Date("2026-12-11T10:15:00Z"));
    failControlsRefresh = true;
    await workspaceNav(page).getByRole("link", { name: "Controls", exact: true }).click();
    await expect(page).toHaveURL("/controls");
    const staleRegion = page.getByRole("status").filter({ hasText: "The list could not be refreshed" });
    await expect(staleRegion).toBeVisible();
    await expect(staleRegion.locator("time")).toHaveAttribute("datetime", /^2026-12-11T10:00:/);

    // Recover Controls, open /controls/12, edit title, and return: updated title renders immediately without stale cache.
    failControlsRefresh = false;
    await staleRegion.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(staleRegion).toHaveCount(0);
    await page.getByRole("link", { name: sampleControl.title }).click();
    await page.getByRole("dialog", { name: sampleControl.title }).getByRole("link", { name: "Open full record" }).click();
    await expect(page).toHaveURL(/\/controls\/12(?:\?|$)/);
    await page.getByRole("button", { name: "Edit control", exact: true }).click();
    const editDrawer = page.getByRole("dialog", { name: "Edit control" });
    await editDrawer.getByLabel("Title").fill("Approve all production releases");
    await editDrawer.getByRole("button", { name: "Save changes", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Approve all production releases", level: 1 })).toBeVisible();

    // Hold GET /api/controls across the return so the test fails if the stale cached title renders.
    const returnGate = { requested: deferred(), release: deferred() };
    controlsGate = returnGate;
    await page.getByRole("navigation", { name: "Control navigation" }).getByRole("link", { name: "Controls", exact: true }).click();
    await expect(page).toHaveURL("/controls");
    await returnGate.requested.promise;
    await expect(page.getByRole("link", { name: sampleControl.title, exact: true })).toHaveCount(0);
    controlsGate = null;
    returnGate.release.resolve();
    await expect(page.getByRole("link", { name: "Approve all production releases" })).toBeVisible();
    await expect(page.getByRole("link", { name: sampleControl.title, exact: true })).toHaveCount(0);
  },
);

test(
  "control writes from control evidence, My work bulk actions, and filtered creation invalidate cached Controls pages",
  async ({ page }) => {
    const manualDigest = `sha256:${"a".repeat(64)}`;
    let currentControl: Control = {
      ...sampleControl,
      title: "Backup recovery verification",
      freshness: { state: "never_provided", date: null },
      reviewDueOn: "2027-02-12",
    };
    let createdControl: Control | null = null;
    const manualEntries: Array<Record<string, unknown>> = [];
    let controlsGate: { requested: ReturnType<typeof deferred>; release: ReturnType<typeof deferred> } | null = null;

    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
    await page.route("**/api/workspace/members*", (route) =>
      route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName], [marco.id, marco.displayName]]) }),
    );
    await page.route(/\/api\/assignment-members(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, members: [priya, marco], nextAfter: null } }),
    );
    await page.route(/\/api\/controls(?:\?|$)/, async (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as {
          title: string;
          objective: string;
          scope: string;
          ownerMemberId: string;
          applicability: Control["applicability"];
          nextReviewOn: string;
        };
        createdControl = {
          ...sampleControl,
          id: "13",
          title: body.title,
          objective: body.objective,
          scope: body.scope,
          ownerMemberId: body.ownerMemberId,
          owner: body.ownerMemberId === marco.id ? marco : priya,
          applicability: body.applicability,
          nextReviewOn: body.nextReviewOn,
          reviewDueOn: body.nextReviewOn,
          freshness: { state: "never_provided", date: null },
          revision: 1,
        };
        return route.fulfill({ status: 201, json: { access: operator, control: createdControl } });
      }
      if (controlsGate) {
        const gate = controlsGate;
        gate.requested.resolve();
        await gate.release.promise;
      }
      const q = (new URL(route.request().url()).searchParams.get("q") ?? "").trim().toLowerCase();
      const allControls = createdControl ? [createdControl, currentControl] : [currentControl];
      const listed = q
        ? allControls.filter((item) => item.title.toLowerCase().includes(q))
        : allControls;
      return route.fulfill({
        json: {
          access: operator,
          controls: listed,
          owners: [marco, priya],
          nextBefore: null,
          hasMore: false,
        },
      });
    });
    await page.route(/\/api\/controls\/\d+\/revisions(?:\?|$)/, (route) => {
      const id = /\/api\/controls\/(\d+)\/revisions/.exec(route.request().url())?.[1];
      const target = id === "13" && createdControl ? createdControl : currentControl;
      return route.fulfill({ json: { access: operator, revisions: [target], nextBefore: null } });
    });
    await page.route(/\/api\/controls\/\d+\/manual-evidence(?:\?|$)/, (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as {
          title: string;
          documentReference: string;
          documentDigest: string;
          evidenceOn: string;
        };
        const saved = {
          id: "91",
          controlRevision: currentControl.revision,
          title: body.title,
          documentReference: body.documentReference,
          documentDigest: body.documentDigest,
          evidenceOn: body.evidenceOn,
          recordedAt: "2026-12-11T10:20:00Z",
          submittedByMemberId: priya.id,
          submittedBy: priya,
          acceptance: null,
          document: null,
        };
        manualEntries.unshift(saved);
        currentControl = {
          ...currentControl,
          freshness: { state: "current", date: body.evidenceOn },
        };
        return route.fulfill({ status: 201, json: { access: operator, evidence: saved } });
      }
      return route.fulfill({ json: { access: operator, evidence: manualEntries, nextBefore: null } });
    });
    await page.route(/\/api\/controls\/\d+\/evidence-items\/library-changes(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, version: 1, changes: [] } }),
    );
    await page.route(/\/api\/controls\/\d+\/prowler-findings(?:\?|$)/, (route) => {
      const controlId = /\/api\/controls\/(\d+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
      return route.fulfill({
        json: {
          access: operator,
          controlId,
          catalogRuleIds: [],
          summary: {
            passingCount: 0,
            failingCount: 0,
            exceptedCount: 0,
            insufficientEvidenceCount: 0,
            notAssessedCount: 0,
            hasPassingEvidence: false,
          },
          scopeAssessments: [],
          findings: [],
          nextAfter: null,
        },
      });
    });
    await page.route(/\/api\/controls\/\d+\/(evidence-links|prowler-evidence|document-pins|evidence-items|evidence-requests|framework-references|scope-links|policies|reviews|evidence-periods|restore-drills)(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: operator,
          configuredAccountId: null,
          links: [],
          evidence: [],
          pins: [],
          items: [],
          requests: [],
          references: [],
          reviews: [],
          periods: [],
          drills: [],
          nextBefore: null,
          nextAfter: null,
        },
      }),
    );
    await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
      const scope = (new URL(route.request().url()).searchParams.get("scope") ?? "mine") as WorkScope;
      const emptyGroup = { total: 0, items: [], nextCursor: null };
      const queueItem = {
        kind: "control_review" as const,
        primaryAction: "review_control" as const,
        id: currentControl.id,
        parentId: null,
        revision: currentControl.revision,
        checkId: null,
        evidenceRevisionDigest: null,
        title: currentControl.title,
        detail: null,
        dueOn: currentControl.nextReviewOn,
        waitingSince: null,
        count: 1,
        owner: currentControl.owner,
        ownerActive: true,
        canAssignOwner: true,
        canMoveDueDate: true,
      };
      const payload: MyWork = {
        access: operator,
        scope,
        asOf: "2026-12-11T10:00:00Z",
        dueSoonDays: 7,
        asked: ["control_review", "control_owner"],
        groups: {
          overdue: emptyGroup,
          dueToday: emptyGroup,
          dueSoon: { total: 1, items: [queueItem], nextCursor: null },
          upcoming: emptyGroup,
          waiting: emptyGroup,
          noDate: emptyGroup,
        },
      };
      return route.fulfill({ json: payload });
    });
    await page.route("**/api/my-work/bulk/assign-owner", (route) => {
      const body = route.request().postDataJSON() as { items: unknown[]; ownerMemberId: string };
      currentControl = {
        ...currentControl,
        ownerMemberId: body.ownerMemberId,
        owner: body.ownerMemberId === marco.id ? marco : priya,
        revision: currentControl.revision + 1,
      };
      return route.fulfill({ status: 201, json: { access: operator, updated: body.items, skipped: [] } });
    });
    await page.route("**/api/my-work/bulk/due-date", (route) => {
      const body = route.request().postDataJSON() as { items: unknown[]; dueOn: string };
      currentControl = {
        ...currentControl,
        nextReviewOn: body.dueOn,
        reviewDueOn: body.dueOn,
        revision: currentControl.revision + 1,
      };
      return route.fulfill({ status: 201, json: { access: operator, updated: body.items, skipped: [] } });
    });

    // 1. Load /controls with "Never provided" cached, then record manual evidence on /controls/12 (486-11).
    await page.goto("/controls");
    const registerTable = page.getByRole("table", { name: "Control definitions" });
    await expect(registerTable.getByRole("link", { name: currentControl.title })).toBeVisible();
    await expect(registerTable.getByText("Never provided")).toBeVisible();

    await registerTable.getByRole("link", { name: currentControl.title }).click();
    await page.getByRole("dialog", { name: currentControl.title }).getByRole("link", { name: "Open full record" }).click();
    await expect(page).toHaveURL(/\/controls\/12(?:\?|$)/);

    await page.getByRole("region", { name: "Evidence items", exact: true })
      .getByRole("button", { name: "Add evidence", exact: true }).click();
    await page.getByRole("menuitem", { name: "Record manual evidence", exact: true }).click();
    const manualDrawer = page.getByRole("dialog", { name: "Record manual evidence", exact: true });
    await manualDrawer.getByLabel("Evidence title").fill("December backup drill receipt");
    await manualDrawer.getByLabel("Evidence date").fill("2026-12-11");
    await manualDrawer.getByLabel("Document reference").fill("BACKUP-DRILL-2026-12.pdf");
    await manualDrawer.getByLabel("File checksum").fill(manualDigest.slice("sha256:".length));
    await manualDrawer.getByRole("button", { name: "Save manual evidence", exact: true }).click();
    await expect(manualDrawer).toHaveCount(0);

    // Hold GET /api/controls across return: stale "Never provided" row must not render from cache.
    const evidenceReturnGate = { requested: deferred(), release: deferred() };
    controlsGate = evidenceReturnGate;
    await page.getByRole("navigation", { name: "Control navigation" }).getByRole("link", { name: "Controls", exact: true }).click();
    await expect(page).toHaveURL("/controls");
    await evidenceReturnGate.requested.promise;
    await expect(page.getByText("Never provided")).toHaveCount(0);
    await expect(page.getByRole("link", { name: currentControl.title, exact: true })).toHaveCount(0);
    controlsGate = null;
    evidenceReturnGate.release.resolve();
    await expect(registerTable.getByText("Current", { exact: true })).toBeVisible();
    await expect(registerTable.getByText("Never provided")).toHaveCount(0);

    // 2. Bulk owner assign and bulk due-date move in My work invalidate cached Controls (486-10).
    await workspaceNav(page).getByRole("link", { name: "My work", exact: true }).click();
    await expect(page).toHaveURL(/\/my-work(?:\?|$)/);
    await page.getByRole("navigation", { name: "Queue scope" }).getByRole("link", { name: "Everyone", exact: true }).click();
    await expect(page).toHaveURL(/scope=everyone/);
    const dueSoon = page.getByRole("region", { name: "Due soon" });
    await dueSoon.getByRole("checkbox", { name: currentControl.title }).check();
    const bulkToolbar = page.getByRole("toolbar", { name: "Selected work items" });
    await bulkToolbar.getByRole("button", { name: "Assign owner", exact: true }).click();
    const assignDialog = page.getByRole("dialog", { name: "Assign owner" });
    await assignDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
    await page.getByRole("option", { name: /^Marco Alvarez/ }).click();
    await assignDialog.getByRole("button", { name: "Assign 1 item", exact: true }).click();
    await expect(assignDialog).toHaveCount(0);
    await expect(dueSoon.getByText("Marco Alvarez")).toBeVisible();

    await dueSoon.getByRole("checkbox", { name: currentControl.title }).check();
    await bulkToolbar.getByRole("button", { name: "Move due date", exact: true }).click();
    const dueDialog = page.getByRole("dialog", { name: "Move due date" });
    await dueDialog.getByLabel("New due date (UTC)").fill("2027-06-01");
    await dueDialog.getByLabel("Reason").fill("Align review cycle with Q2 audit.");
    await dueDialog.getByRole("button", { name: "Move due date", exact: true }).click();
    await expect(dueDialog).toHaveCount(0);
    await expect(dueSoon.locator('time[datetime="2027-06-01"]')).toBeVisible();

    const myWorkReturnGate = { requested: deferred(), release: deferred() };
    controlsGate = myWorkReturnGate;
    await workspaceNav(page).getByRole("link", { name: "Controls", exact: true }).click();
    await expect(page).toHaveURL("/controls");
    await myWorkReturnGate.requested.promise;
    await expect(registerTable.getByText("Priya Shah")).toHaveCount(0);
    await expect(registerTable.locator('time[datetime="2027-02-12"]')).toHaveCount(0);
    await expect(page.getByRole("link", { name: currentControl.title, exact: true })).toHaveCount(0);
    controlsGate = null;
    myWorkReturnGate.release.resolve();
    await expect(registerTable.getByText("Marco Alvarez")).toBeVisible();
    await expect(registerTable.locator('time[datetime="2027-06-01"]')).toBeVisible();

    // 3. Under a server-evaluated filter (?q=backup), creating a non-matching control clears activePageKey (486-13).
    const filterLoaded = page.waitForResponse((response) =>
      response.request().method() === "GET"
      && response.url().includes("/api/controls")
      && new URL(response.url()).searchParams.get("q") === "backup",
    );
    await page.getByRole("searchbox", { name: "Search controls" }).fill("backup");
    await expect(page).toHaveURL(/\/controls\?q=backup/);
    await filterLoaded;
    await expect(registerTable.getByRole("link", { name: "Backup recovery verification" })).toBeVisible();

    const relistGate = { requested: deferred(), release: deferred() };
    controlsGate = relistGate;
    await page.getByRole("button", { name: "New control", exact: true }).click();
    const createDrawer = page.getByRole("dialog", { name: "New control" });
    await createDrawer.getByLabel("Title").fill("Access reviews");
    await createDrawer.getByLabel("Objective").fill("Review production access quarterly.");
    await createDrawer.getByLabel("Scope").fill("Production IAM accounts");
    await expect(chosenPerson(createDrawer, "Control owner")).toHaveText("Priya Shah");
    await createDrawer.getByLabel("Next review date").fill("2027-05-01");
    await createDrawer.getByRole("button", { name: "Save control", exact: true }).click();
    await expect(createDrawer).toHaveCount(0);

    const newPeek = page.getByRole("dialog", { name: "Access reviews" });
    await expect(newPeek).toBeVisible();
    await relistGate.requested.promise;
    await newPeek.getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page).toHaveURL(/\/controls\/13\?/);

    // Release the aborted/superseded relist gate, then hold the return read to /controls?q=backup.
    const filteredReturnGate = { requested: deferred(), release: deferred() };
    controlsGate = filteredReturnGate;
    relistGate.release.resolve();

    await page.getByRole("navigation", { name: "Control navigation" }).getByRole("link", { name: "Controls", exact: true }).click();
    await expect(page).toHaveURL("/controls?q=backup");
    await filteredReturnGate.requested.promise;
    await expect(registerTable.getByRole("link", { name: "Access reviews", exact: true })).toHaveCount(0);
    controlsGate = null;
    filteredReturnGate.release.resolve();
    await expect(registerTable.getByRole("link", { name: "Backup recovery verification" })).toBeVisible();
    await expect(registerTable.getByRole("link", { name: "Access reviews", exact: true })).toHaveCount(0);
  },
);
