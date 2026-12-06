import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type {
  ControlEvidenceReadiness,
  ScopeEvidenceControl,
  ScopeEvidenceCounts,
} from "../src/scoped-control-evidence/transport";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";

type ScopeEntry = components["schemas"]["ScopeEntry"];
type EvidenceRequest = import("../src/controls/evidenceRequestTransport").EvidenceRequest;

const actor = { workspaceId: "scope-readiness-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;

const primaryScope: ScopeEntry = {
  id: "9007199254740995",
  kind: "system",
  name: "Core payments",
  description: "Handles production settlement.",
  createdAt: "2026-11-20T09:00:00Z",
  createdByMemberId: actor.memberId,
};

const duplicateScope: ScopeEntry = {
  id: "9007199254740991",
  kind: "environment",
  name: "Core payments",
  description: "Isolated staging environment.",
  createdAt: "2026-11-18T08:00:00Z",
  createdByMemberId: actor.memberId,
};

const controlCurrent: ScopeEvidenceControl = {
  id: "9007199254741005",
  title: "Enforce production change approvals",
  revision: 2,
  ownerMemberId: actor.memberId,
  ownerActive: true,
  evidenceStatus: "current",
  hasCurrentManualEvidence: true,
  hasCurrentCheckEvidence: true,
};

const controlEarlierOnly: ScopeEvidenceControl = {
  id: "9007199254741003",
  title: "Rotate deployment signing keys",
  revision: 3,
  ownerMemberId: "former-operator",
  ownerActive: false,
  evidenceStatus: "earlier_only",
  hasCurrentManualEvidence: false,
  hasCurrentCheckEvidence: false,
};

const controlMissing: ScopeEvidenceControl = {
  id: "9007199254741001",
  title: "Verify backup restore drill",
  revision: 1,
  ownerMemberId: actor.memberId,
  ownerActive: true,
  evidenceStatus: "none",
  hasCurrentManualEvidence: false,
  hasCurrentCheckEvidence: false,
};

const controlFourth: ScopeEvidenceControl = {
  id: "9007199254740999",
  title: "Review privileged session logs",
  revision: 2,
  ownerMemberId: actor.memberId,
  ownerActive: true,
  evidenceStatus: "current",
  hasCurrentManualEvidence: false,
  hasCurrentCheckEvidence: true,
};

const detailControl: Control = {
  id: controlCurrent.id,
  title: controlCurrent.title,
  objective: "Ensure every production change has an independent approval record.",
  scope: "Production repositories and deployment pipelines.",
  ownerMemberId: actor.memberId,
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  createdAt: "2026-11-10T10:00:00Z",
  createdByMemberId: actor.memberId,
  revision: 2,
  revisedAt: "2026-12-01T10:00:00Z",
  revisedByMemberId: actor.memberId,
};

const sampleRequest: EvidenceRequest = {
  id: "9007199254742001",
  controlId: controlCurrent.id,
  controlRevision: 2,
  controlTitle: controlCurrent.title,
  prompt: "Attach the latest deployment approval export",
  assigneeMemberId: actor.memberId,
  assigneeActive: true,
  dueOn: "2026-12-10",
  requestedAt: "2026-12-01T11:00:00Z",
  requestedByMemberId: "requesting-operator",
  status: "open",
  overdue: false,
  submission: null,
};

const scopeCatalogPath = /\/api\/program\/scope(?:\?|$)/;
const readinessPath = /\/api\/workspace\/readiness\/control-evidence(?:\?|$)/;
const asOf = "2026-12-03T09:15:30.123456Z";

function readinessPayload(
  entry: ScopeEntry,
  counts: ScopeEvidenceCounts,
  controls: ScopeEvidenceControl[],
  nextBefore: string | null = null,
  timestamp = asOf,
): ControlEvidenceReadiness {
  return {
    access: actor,
    scopeEntry: { id: entry.id, kind: entry.kind, name: entry.name },
    asOf: timestamp,
    counts,
    controls,
    nextBefore,
  };
}

async function mockOverviewShell(page: Page, getAccess: () => WorkspaceAccess | undefined = () => actor) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({
      json: {
        access: getAccess(),
        total: 0,
        passed: 0,
        failed: 0,
        insufficientEvidence: 0,
        repositoryCount: 0,
        latestCheckedAt: null,
        recentChecks: [],
      },
    }),
  );
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) =>
    route.fulfill({
      json: { access: getAccess(), scope: "mine", asOf: "2026-12-03", totalOverdue: 0, requests: [], nextAfter: null },
    }),
  );
}

function panel(page: Page): Locator {
  return page.getByRole("region", { name: "Control evidence by program scope", exact: true });
}

function titledAlert(page: Page, section: Locator, title: RegExp): Locator {
  return section.getByRole("alert").filter({ has: page.getByRole("heading", { level: 3, name: title }) });
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((release) => {
    resolve = release;
  });
  return { promise, resolve };
}

async function switchAppearance(page: Page, optionName: string) {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (compact) {
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    if (!(await drawer.isVisible())) {
      await page.getByRole("button", { name: "Open navigation", exact: true }).click();
      await expect(drawer).toBeVisible();
    }
    await drawer.getByRole("button", { name: "Appearance", exact: true }).click();
    await page.getByRole("menuitemradio", { name: optionName, exact: true }).click();
    if (await drawer.isVisible()) {
      await page.keyboard.press("Escape");
      await expect(drawer).toHaveCount(0);
    }
    return;
  }
  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: optionName, exact: true }).click();
}

test("picks an exact saved scope including duplicate names and distinguishes evidence and scope-link states", async ({ page }) => {
  await mockOverviewShell(page);
  const scopeReads: Array<string | null> = [];
  const readinessReads: Array<{ scopeEntryId: string | null; before: string | null }> = [];

  await page.route(scopeCatalogPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    scopeReads.push(before);
    return route.fulfill({
      json: {
        access: actor,
        entries: before ? [duplicateScope] : [primaryScope],
        nextBefore: before ? null : primaryScope.id,
      },
    });
  });

  await page.route(readinessPath, (route) => {
    const query = new URL(route.request().url()).searchParams;
    const scopeEntryId = query.get("scopeEntryId");
    const before = query.get("before");
    readinessReads.push({ scopeEntryId, before });
    if (scopeEntryId === duplicateScope.id) {
      return route.fulfill({
        json: readinessPayload(
          duplicateScope,
          { currentEvidence: 0, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 2 },
          [],
          null,
          "2026-12-03T09:16:00Z",
        ),
      });
    }
    return route.fulfill({
      json: readinessPayload(
        primaryScope,
        { currentEvidence: 1, earlierEvidenceOnly: 1, noEvidence: 1, earlierScopeOnly: 1 },
        [controlCurrent, controlEarlierOnly, controlMissing],
      ),
    });
  });

  await page.goto("/");
  const section = panel(page);
  await expect(section).toContainText("Check results and review decisions are recorded separately.");
  await expect(section).toContainText(`${primaryScope.name} · System`);
  await expect(section.locator(`time[datetime="${asOf}"]`)).toBeVisible();

  const rows = section.getByRole("list", { name: "Scoped controls", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("Manual and check evidence");
  await expect(rows.nth(0)).toContainText("Revision 2");
  await expect(rows.nth(1)).toContainText("Evidence on earlier revision only");
  await expect(rows.nth(1)).toContainText("Unknown member");
  await expect(rows.nth(1)).not.toContainText(controlEarlierOnly.ownerMemberId);
  await expect(rows.nth(1)).toContainText("Owner · Revision 3 · No longer an operator");
  await expect(rows.nth(1)).not.toContainText("Left the workspace");
  await expect(rows.nth(2)).toContainText("No recorded evidence");
  await expect(rows.nth(2)).toContainText("Revision 1");

  const loadOlderScopes = section.getByRole("button", { name: "Load older scope entries", exact: true });
  await loadOlderScopes.press("Enter");
  await expect(loadOlderScopes).toHaveCount(0);
  await expect(readinessReads).toHaveLength(1);
  const combobox = section.getByRole("combobox", { name: /^Program scope/ });
  await expect(combobox).toBeFocused();

  await combobox.click();
  await page.getByRole("option", { name: /Environment/ }).click();

  await expect(section).toContainText(`${duplicateScope.name} · Environment`);
  await expect(section.getByRole("heading", { level: 3 })).toBeVisible();
  await expect(section).toContainText("2 applicable controls");
  await expect(section.getByRole("link", { name: "Open Controls", exact: true })).toHaveAttribute("href", "/controls");
  expect(scopeReads.filter((cursor) => cursor !== null)).toEqual([primaryScope.id]);
  expect(readinessReads).toEqual([
    { scopeEntryId: primaryScope.id, before: null },
    { scopeEntryId: duplicateScope.id, before: null },
  ]);
});

test("names each scoped control's owner and says why they can no longer own it", async ({ page }) => {
  await mockOverviewShell(page);
  const stillMember: ScopeEvidenceControl = {
    ...controlEarlierOnly, ownerMemberId: "marco-alvarez", ownerActive: false, owner: person("marco-alvarez", "Marco Alvarez"),
  };
  const left: ScopeEvidenceControl = {
    ...controlMissing, ownerMemberId: "sam-okafor", ownerActive: false, owner: person("sam-okafor", "Sam Okafor", false),
  };
  const operator: ScopeEvidenceControl = { ...controlCurrent, owner: person(actor.memberId, "Priya Shah") };
  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries: [primaryScope], nextBefore: null } }),
  );
  await page.route(readinessPath, (route) =>
    route.fulfill({
      json: readinessPayload(
        primaryScope,
        { currentEvidence: 1, earlierEvidenceOnly: 1, noEvidence: 1, earlierScopeOnly: 0 },
        [operator, stillMember, left],
      ),
    }),
  );

  await page.goto("/");
  const rows = panel(page).getByRole("list", { name: "Scoped controls", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("Priya Shah");
  await expect(rows.nth(0)).not.toContainText(/No longer an operator|Left the workspace/);
  await expect(rows.nth(1)).toContainText("Marco Alvarez");
  await expect(rows.nth(1)).toContainText("No longer an operator");
  await expect(rows.nth(1)).not.toContainText("Left the workspace");
  await expect(rows.nth(2)).toContainText("Sam Okafor");
  await expect(rows.nth(2)).toContainText("Left the workspace");
  await expect(rows.nth(2)).not.toContainText("No longer an operator");
  await expect(panel(page)).not.toContainText("marco-alvarez");
});

test("a scoped control whose only pinned check was not applicable is listed with the pin counted, and the scope stays shown", async ({ page }) => {
  await mockOverviewShell(page);
  const outcomes = { passed: 0, failed: 0, insufficientEvidence: 0, notApplicable: 1 };
  const notApplicableOnly: ScopeEvidenceControl = {
    ...controlMissing,
    owner: person(actor.memberId, "Priya Shah"),
    currentCheckOutcomes: outcomes,
    freshness: { state: "never_provided", date: null },
    evidenced: false,
  };
  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries: [primaryScope], nextBefore: null } }),
  );
  await page.route(readinessPath, (route) =>
    route.fulfill({
      json: readinessPayload(
        primaryScope,
        {
          currentEvidence: 0, staleEvidence: 0, earlierEvidenceOnly: 0, noEvidence: 1, earlierScopeOnly: 0,
          currentCheckOutcomes: outcomes,
          freshness: { current: 0, dueSoon: 0, stale: 0, neverProvided: 1, evidenced: 0, checkNotPassing: 0 },
        },
        [notApplicableOnly],
      ),
    }),
  );

  await page.goto("/");
  const section = panel(page);
  const rows = section.getByRole("list", { name: "Scoped controls", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(1);
  await expect(rows.first().getByRole("link", { name: controlMissing.title, exact: true })).toBeVisible();
  await expect(rows.first()).toContainText("Not applicable");
  await expect(rows.first()).toContainText("1");
  await expect(rows.first().locator('[data-status-form="badge"]')).toHaveCount(0);
  await expect(section.getByText("Evidenced 0 of 1", { exact: false })).toBeVisible();
  await expect(section.getByRole("alert")).toHaveCount(0);
});

test("a scoped control whose passed check's custom rule is not reported is counted as not reported and not evidenced", async ({ page }) => {
  await mockOverviewShell(page);
  const outcomes = { passed: 0, failed: 0, insufficientEvidence: 0, notApplicable: 0, notReported: 1 };
  const notReported: ScopeEvidenceControl = {
    ...controlCurrent,
    owner: person(actor.memberId, "Priya Shah"),
    hasCurrentManualEvidence: true,
    hasCurrentCheckEvidence: true,
    currentCheckOutcomes: outcomes,
    freshness: { state: "current", date: "2026-11-30" },
    evidenced: false,
  };
  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries: [primaryScope], nextBefore: null } }),
  );
  await page.route(readinessPath, (route) =>
    route.fulfill({
      json: readinessPayload(
        primaryScope,
        {
          currentEvidence: 1, staleEvidence: 0, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0,
          currentCheckOutcomes: outcomes,
          freshness: { current: 1, dueSoon: 0, stale: 0, neverProvided: 0, evidenced: 0, checkNotPassing: 1 },
        },
        [notReported],
      ),
    }),
  );

  await page.goto("/");
  const section = panel(page);
  const rows = section.getByRole("list", { name: "Scoped controls", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("Not reported");
  await expect(rows.first()).toContainText("1 of 1 check");
  await expect(rows.first()).toContainText("Not counted as evidenced");
  await expect(rows.first().locator('[data-status-form="badge"]')).toHaveCount(0);
  await expect(section.getByText("Evidenced 0 of 1", { exact: false })).toBeVisible();
  await expect(section.getByText("Held back by checks 1", { exact: false })).toBeVisible();
  await expect(section.getByRole("alert")).toHaveCount(0);
});

test("rejects a scoped control readiness payload whose notReported presence differs between the scope and a control row", async ({ page }) => {
  await mockOverviewShell(page);
  let scopeHasNotReported = true;
  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries: [primaryScope], nextBefore: null } }),
  );
  await page.route(readinessPath, (route) => {
    const withNotReported = { passed: 1, failed: 0, insufficientEvidence: 0, notApplicable: 0, notReported: 0 };
    const withoutNotReported = { passed: 1, failed: 0, insufficientEvidence: 0, notApplicable: 0 };
    return route.fulfill({
      json: readinessPayload(
        primaryScope,
        {
          currentEvidence: 1, staleEvidence: 0, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0,
          currentCheckOutcomes: scopeHasNotReported ? withNotReported : withoutNotReported,
          freshness: { current: 1, dueSoon: 0, stale: 0, neverProvided: 0, evidenced: 1, checkNotPassing: 0 },
        },
        [{
          ...controlCurrent,
          owner: person(actor.memberId, "Priya Shah"),
          hasCurrentManualEvidence: true,
          hasCurrentCheckEvidence: true,
          currentCheckOutcomes: scopeHasNotReported ? withoutNotReported : withNotReported,
          freshness: { state: "current", date: "2026-11-30" },
          evidenced: true,
        }],
      ),
    });
  });

  await page.goto("/");
  const section = panel(page);
  await expect(section.getByRole("alert")).toBeVisible();
  await expect(section.getByRole("link", { name: controlCurrent.title })).toHaveCount(0);

  scopeHasNotReported = false;
  await page.reload();
  await expect(section.getByRole("alert")).toBeVisible();
  await expect(section.getByRole("link", { name: controlCurrent.title })).toHaveCount(0);
});

test("opens authorized control detail by keyboard, flags a changed revision, and preserves the evidence-request route", async ({ page }) => {
  await mockOverviewShell(page);
  let genericCatalogueReads = 0;
  let serverRevision = 2;

  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries: [primaryScope], nextBefore: null } }),
  );
  await page.route(readinessPath, (route) =>
    route.fulfill({
      json: readinessPayload(
        primaryScope,
        { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
        [controlCurrent],
      ),
    }),
  );
  await page.route("**/api/controls", (route) => {
    genericCatalogueReads += 1;
    return route.abort();
  });
  await page.route(`**/api/controls/${controlCurrent.id}/revisions`, (route) =>
    route.fulfill({
      json: {
        access: actor,
        revisions: [
          { ...detailControl, revision: serverRevision, title: serverRevision > 2 ? "Enforce production approvals v4" : detailControl.title },
          { ...detailControl, revision: 1 },
        ],
        nextBefore: null,
      },
    }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/manual-evidence*`, (route) =>
    route.fulfill({ json: { access: actor, evidence: [], nextBefore: null } }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/evidence-requests/${sampleRequest.id}`, (route) =>
    route.fulfill({ json: { access: actor, request: sampleRequest } }),
  );

  await page.goto("/");
  const section = panel(page);
  const link = section.getByRole("link", { name: controlCurrent.title, exact: true });
  await expect(link).toHaveAttribute("href", `/controls?control=${controlCurrent.id}&revision=2`);
  await link.press("Enter");

  const detailHeading = page.getByRole("heading", { level: 1, name: detailControl.title, exact: true });
  await expect(detailHeading).toBeFocused();
  await expect(page.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: "The control revision changed." })).toHaveCount(0);

  await page.getByRole("button", { name: "View manual evidence", exact: true }).press("Enter");
  await expect(page.getByText("No manual evidence has been recorded.", { exact: true })).toBeVisible();

  await page.goBack();
  await expect(panel(page)).toBeVisible();

  serverRevision = 4;
  await section.getByRole("link", { name: controlCurrent.title, exact: true }).press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: "Enforce production approvals v4", exact: true })).toBeFocused();
  const changedBanner = page.getByRole("alert").filter({ hasText: "The control revision changed." });
  await expect(changedBanner).toBeVisible();
  await expect(changedBanner).toContainText("Opened from revision 2. Showing current revision 4.");

  await page.goto(`/?view=controls&control=${controlCurrent.id}&request=${sampleRequest.id}`);
  await expect(page.getByRole("heading", { name: "Evidence request", exact: true })).toBeVisible();
  await expect(page.getByText(sampleRequest.prompt, { exact: true })).toBeVisible();

  await page.goto(`/?view=controls&control=${controlCurrent.id}&request=${sampleRequest.id}&request=5`);
  await expect(page.getByRole("alert").filter({ hasText: "Evidence request unavailable." })).toBeVisible();
  expect(genericCatalogueReads).toBe(0);
});

test("paginates scoped controls, resets on snapshot changes, and preserves keyboard focus across stale responses", async ({ page }) => {
  await mockOverviewShell(page);
  const heldPageThree = deferred();
  const heldSwitch = deferred();
  const switchSettled = deferred();
  let primaryLoads = 0;
  let duplicateUpdated = false;
  let holdDuplicateRefresh = false;

  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries: [primaryScope, duplicateScope], nextBefore: null } }),
  );

  await page.route(readinessPath, async (route) => {
    const query = new URL(route.request().url()).searchParams;
    const scopeEntryId = query.get("scopeEntryId");
    const before = query.get("before");

    if (scopeEntryId === primaryScope.id) {
      primaryLoads += 1;
      if (primaryLoads === 1) {
        return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
      }
      if (!before) {
        return route.fulfill({
          json: readinessPayload(
            primaryScope,
            { currentEvidence: 2, earlierEvidenceOnly: 1, noEvidence: 1, earlierScopeOnly: 0 },
            [controlCurrent, controlEarlierOnly],
            controlEarlierOnly.id,
          ),
        });
      }
      if (before === controlEarlierOnly.id) {
        return route.fulfill({
          json: readinessPayload(
            primaryScope,
            { currentEvidence: 2, earlierEvidenceOnly: 1, noEvidence: 1, earlierScopeOnly: 0 },
            [controlMissing],
            controlMissing.id,
          ),
        });
      }
      if (before === controlMissing.id) {
        await heldPageThree.promise;
        return route.fulfill({
          json: readinessPayload(
            primaryScope,
            { currentEvidence: 2, earlierEvidenceOnly: 1, noEvidence: 1, earlierScopeOnly: 0 },
            [controlFourth],
            null,
          ),
        });
      }
    }

    if (scopeEntryId === duplicateScope.id) {
      if (holdDuplicateRefresh) {
        await heldSwitch.promise;
        try {
          await route.fulfill({
            json: readinessPayload(
              duplicateScope,
              { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
              [controlCurrent],
            ),
          });
        } catch {
          // Replaced by primaryScope selection.
        } finally {
          switchSettled.resolve();
        }
        return;
      }
      if (before === controlCurrent.id) {
        duplicateUpdated = true;
        return route.fulfill({
          json: readinessPayload(
            duplicateScope,
            { currentEvidence: 2, earlierEvidenceOnly: 0, noEvidence: 1, earlierScopeOnly: 0 },
            [controlMissing],
            null,
          ),
        });
      }
      if (before === controlMissing.id) {
        return route.fulfill({
          json: readinessPayload(
            duplicateScope,
            { currentEvidence: 2, earlierEvidenceOnly: 0, noEvidence: 1, earlierScopeOnly: 0 },
            [controlFourth],
            null,
          ),
        });
      }
      return route.fulfill({
        json: readinessPayload(
          duplicateScope,
          duplicateUpdated
            ? { currentEvidence: 2, earlierEvidenceOnly: 0, noEvidence: 1, earlierScopeOnly: 0 }
            : { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 1, earlierScopeOnly: 0 },
          duplicateUpdated ? [controlCurrent, controlMissing] : [controlCurrent],
          duplicateUpdated ? controlMissing.id : controlCurrent.id,
        ),
      });
    }
  });

  await page.goto("/");
  const section = panel(page);
  await expect(titledAlert(page, section, /could not load scoped control evidence/i)).toBeVisible();
  await section.getByRole("button", { name: "Retry", exact: true }).press("Enter");

  const scopedLinks = section.getByRole("list", { name: "Scoped controls", exact: true }).getByRole("link");
  await expect(scopedLinks).toHaveText([controlCurrent.title, controlEarlierOnly.title]);

  const loadMore = section.getByRole("button", { name: "Load more scoped controls", exact: true });
  await loadMore.press("Enter");
  await expect(scopedLinks).toHaveText([controlCurrent.title, controlEarlierOnly.title, controlMissing.title]);
  await expect(loadMore).toBeFocused();

  const pageThreeRequest = page.waitForRequest((req) => readinessPath.test(req.url()) && new URL(req.url()).searchParams.get("before") === controlMissing.id);
  try {
    await loadMore.press("Enter");
    await pageThreeRequest;
    await section.getByRole("link", { name: "Program scope", exact: true }).focus();
  } finally {
    heldPageThree.resolve();
  }
  await expect(scopedLinks).toHaveText([controlCurrent.title, controlEarlierOnly.title, controlMissing.title, controlFourth.title]);
  await expect(section.getByRole("link", { name: "Program scope", exact: true })).toBeFocused();

  await section.getByRole("combobox", { name: /^Program scope/ }).click();
  await page.getByRole("option", { name: /Environment/ }).click();
  await expect(scopedLinks).toHaveText([controlCurrent.title]);

  await section.getByRole("button", { name: "Load more scoped controls", exact: true }).press("Enter");
  await expect(scopedLinks).toHaveText([controlCurrent.title, controlMissing.title]);
  await expect(section.getByRole("button", { name: "Load more scoped controls", exact: true })).toBeFocused();

  await section.getByRole("button", { name: "Load more scoped controls", exact: true }).press("Enter");
  await expect(scopedLinks).toHaveText([controlCurrent.title, controlMissing.title, controlFourth.title]);
  await expect(section.getByRole("link", { name: controlFourth.title, exact: true })).toBeFocused();

  holdDuplicateRefresh = true;
  const heldRefresh = page.waitForRequest(readinessPath);
  try {
    await section.getByRole("button", { name: "Refresh scoped evidence", exact: true }).press("Enter");
    await heldRefresh;
    await section.getByRole("combobox", { name: /^Program scope/ }).click();
    await page.getByRole("option", { name: /System/ }).click();
    await expect(scopedLinks).toHaveText([controlCurrent.title, controlEarlierOnly.title]);
  } finally {
    heldSwitch.resolve();
    await switchSettled.promise;
  }
  await expect(scopedLinks).toHaveText([controlCurrent.title, controlEarlierOnly.title]);
});

test("handles empty scope catalogue, rejects malformed or forged states, and restricts access to non-demo operators", async ({ page }) => {
  let access: WorkspaceAccess = actor;
  await mockOverviewShell(page, () => access);

  let mode: "empty" | "malformed" = "empty";
  let readinessCalls = 0;
  let revisionCalls = 0;

  await page.route(scopeCatalogPath, (route) => {
    if (mode === "empty") return route.fulfill({ json: { access, entries: [], nextBefore: null } });
    return route.fulfill({ json: { access, entries: [primaryScope], nextBefore: null } });
  });
  await page.route(readinessPath, (route) => {
    readinessCalls += 1;
    return route.fulfill({
      json: readinessPayload(
        primaryScope,
        { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
        [{ ...controlCurrent, hasCurrentManualEvidence: false, hasCurrentCheckEvidence: false }],
      ),
    });
  });
  await page.route(`**/api/controls/${controlCurrent.id}/revisions`, (route) => {
    revisionCalls += 1;
    return route.fulfill({ json: { access, revisions: [detailControl], nextBefore: null } });
  });

  const scopes = page.waitForResponse((response) => new URL(response.url()).pathname === "/api/program/scope");
  await page.goto("/");
  await scopes;
  const section = panel(page);
  await expect(page.getByRole("heading", { name: "Home", level: 1 })).toBeVisible();
  await expect(section).toHaveCount(0);
  expect(readinessCalls).toBe(0);

  mode = "malformed";
  await page.reload();
  await expect(titledAlert(page, section, /scoped control evidence unavailable/i)).toBeVisible();
  await expect(section.getByRole("link", { name: controlCurrent.title })).toHaveCount(0);

  await page.goto(`/?view=controls&control=${controlCurrent.id}&revision=99`);
  await expect(page.getByRole("alert").filter({ hasText: "Control unavailable." })).toBeVisible();
  await expect(page.getByText(detailControl.objective, { exact: true })).toHaveCount(0);
  expect(revisionCalls).toBeGreaterThanOrEqual(1);
  expect(revisionCalls).toBeLessThanOrEqual(2);

  for (const restricted of [
    { ...actor, role: "reviewer" as const },
    { ...actor, role: "tester" as const },
    { ...actor, workspaceId: "demo" },
  ]) {
    const beforeCalls = readinessCalls + revisionCalls;
    access = restricted;
    await page.goto("/");
    await expect(panel(page)).toHaveCount(0);
    await page.goto(`/?view=controls&control=${controlCurrent.id}&revision=2`);
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    expect(readinessCalls + revisionCalls).toBe(beforeCalls);
  }
});

test("wraps long names without overflow and passes WCAG 2.2 AA in light and dark modes", { tag: "@matrix" }, async ({ page }) => {
  await mockOverviewShell(page);
  const longScope: ScopeEntry = {
    ...primaryScope,
    name: `Payments_${"Segment_".repeat(12)}Env`,
  };
  const longControl: ScopeEvidenceControl = {
    ...controlCurrent,
    id: "9007199254741999",
    title: `Continuous_${"Verification_".repeat(9)}Control`,
    ownerMemberId: `operator_${"a".repeat(52)}`,
  };

  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries: [longScope], nextBefore: null } }),
  );
  await page.route(readinessPath, (route) =>
    route.fulfill({
      json: readinessPayload(
        longScope,
        { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
        [longControl],
      ),
    }),
  );

  const narrow = page.viewportSize()?.width === 360;
  if (narrow) await page.setViewportSize({ width: 320, height: 800 });
  await page.goto("/");
  if (narrow) {
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await expect(page.locator("html")).toHaveCSS("font-size", "32px");
  }

  const section = panel(page);
  await expect(section.getByRole("link", { name: longControl.title, exact: true })).toBeVisible();
  await expect(section.getByRole("button", { name: "Refresh scoped evidence", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);

  const lightScan = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(lightScan.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);

  await switchAppearance(page, "Dark");
  await expect.poll(() => page.evaluate(() => localStorage.getItem("open-compliance.appearance"))).toContain('"mode":"dark"');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);

  const darkScan = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(darkScan.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
});

test("restores selected scope, requested page depth, and exact opening row focus on browser Back across 32 controls", { tag: "@matrix" }, async ({ page }) => {
  await mockOverviewShell(page);
  const controls32: ScopeEvidenceControl[] = Array.from({ length: 32 }, (_, index) => ({
    id: String(9007199254741232n - BigInt(index)),
    title: `Scoped control ${String(index + 1).padStart(2, "0")}`,
    revision: 2,
    ownerMemberId: actor.memberId,
    ownerActive: true,
    evidenceStatus: index % 2 === 0 ? "current" : "none",
    hasCurrentManualEvidence: index % 2 === 0,
    hasCurrentCheckEvidence: false,
  }));
  const control31 = controls32[30]!;
  const control32 = controls32[31]!;
  let activeControls = controls32;
  let duplicateUnavailable = false;
  let trackedReads: Array<{ scopeEntryId: string | null; before: string | null }> = [];

  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries: [primaryScope, duplicateScope], nextBefore: null } }),
  );
  await page.route(readinessPath, (route) => {
    const query = new URL(route.request().url()).searchParams;
    const scopeEntryId = query.get("scopeEntryId");
    const before = query.get("before");
    trackedReads.push({ scopeEntryId, before });

    if (scopeEntryId === primaryScope.id) {
      return route.fulfill({
        json: readinessPayload(
          primaryScope,
          { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
          [controlCurrent],
        ),
      });
    }
    if (duplicateUnavailable) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    const totalCurrent = activeControls.filter((c) => c.evidenceStatus === "current").length;
    const totalNone = activeControls.length - totalCurrent;
    const counts: ScopeEvidenceCounts = {
      currentEvidence: totalCurrent,
      earlierEvidenceOnly: 0,
      noEvidence: totalNone,
      earlierScopeOnly: 0,
    };
    if (!before) {
      const page1 = activeControls.slice(0, 30);
      return route.fulfill({
        json: readinessPayload(duplicateScope, counts, page1, activeControls.length > 30 ? page1.at(-1)!.id : null),
      });
    }
    const page2 = activeControls.slice(30);
    return route.fulfill({ json: readinessPayload(duplicateScope, counts, page2, null) });
  });
  await page.route(`**/api/controls/*/revisions`, (route) => {
    const id = route.request().url().match(/\/api\/controls\/([^/]+)\/revisions/)?.[1] ?? control32.id;
    const item = controls32.find((c) => c.id === id) ?? control32;
    return route.fulfill({
      json: {
        access: actor,
        revisions: [{ ...detailControl, id: item.id, title: item.title, revision: item.revision }],
        nextBefore: null,
      },
    });
  });

  await page.goto("/");
  const section = panel(page);
  await expect(section.getByRole("link", { name: controlCurrent.title, exact: true })).toBeVisible();

  await section.getByRole("combobox", { name: /^Program scope/ }).click();
  await page.getByRole("option", { name: /Environment/ }).click();

  const scopedLinks = section.getByRole("list", { name: "Scoped controls", exact: true }).getByRole("link");
  await expect(scopedLinks).toHaveCount(30);
  await section.getByRole("button", { name: "Load more scoped controls", exact: true }).press("Enter");
  await expect(scopedLinks).toHaveCount(32);

  const link32 = section.getByRole("link", { name: control32.title, exact: true });
  await link32.focus();
  trackedReads = [];
  await link32.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: control32.title, exact: true })).toBeFocused();

  await page.goBack();
  await expect(section).toContainText(`${duplicateScope.name} · Environment`);
  await expect(scopedLinks).toHaveCount(32);
  await expect(link32).toBeFocused();
  expect(trackedReads).toEqual([
    { scopeEntryId: duplicateScope.id, before: null },
    { scopeEntryId: duplicateScope.id, before: controls32[29]!.id },
  ]);

  await link32.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: control32.title, exact: true })).toBeFocused();
  activeControls = controls32.slice(0, 31);
  await page.goBack();
  await expect(scopedLinks).toHaveCount(31);
  const sectionHeading = section.getByRole("heading", { name: "Control evidence by program scope", exact: true });
  await expect(sectionHeading).toBeFocused();

  const link31 = section.getByRole("link", { name: control31.title, exact: true });
  await link31.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: control31.title, exact: true })).toBeFocused();
  duplicateUnavailable = true;
  await page.goBack();
  await expect(titledAlert(page, section, /scoped control evidence unavailable/i)).toBeVisible();
  await expect(sectionHeading).toBeFocused();

  // Normal navigation to Overview loads the default scope cleanly without stealing focus.
  await page.goto("/?view=controls");
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (compact) {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    await page.getByRole("dialog", { name: "Navigation", exact: true }).getByRole("link", { name: "Home", exact: true }).click();
  } else {
    await page.getByRole("navigation", { name: "Workspace navigation", exact: true }).getByRole("link", { name: "Home", exact: true }).click();
  }
  await expect(section.getByRole("link", { name: controlCurrent.title, exact: true })).toBeVisible();
  await expect(sectionHeading).not.toBeFocused();
});

test("shows a busy skeleton status on first load instead of a spinner and caps the facts strip at five items", async ({ page }) => {
  await mockOverviewShell(page);
  const holdScopes = deferred();
  const holdReadiness = deferred();
  const outcomes = { passed: 1, failed: 0, insufficientEvidence: 0, notApplicable: 0, notReported: 0 };

  await page.route(scopeCatalogPath, async (route) => {
    await holdScopes.promise;
    return route.fulfill({ json: { access: actor, entries: [primaryScope], nextBefore: null } });
  });
  await page.route(readinessPath, async (route) => {
    await holdReadiness.promise;
    return route.fulfill({
      json: readinessPayload(
        primaryScope,
        {
          currentEvidence: 1,
          staleEvidence: 0,
          earlierEvidenceOnly: 0,
          noEvidence: 0,
          earlierScopeOnly: 0,
          currentCheckOutcomes: outcomes,
          freshness: { current: 1, dueSoon: 0, stale: 0, neverProvided: 0, evidenced: 1, checkNotPassing: 0 },
        },
        [{
          ...controlCurrent,
          owner: person(actor.memberId, "Priya Shah"),
          currentCheckOutcomes: outcomes,
          freshness: { state: "current", date: "2026-12-01" },
          evidenced: true,
        }],
      ),
    });
  });

  await page.goto("/");
  const section = panel(page);
  try {
    await expect(section.locator('[aria-busy="true"]')).toBeVisible();
    await expect(section.getByRole("status").filter({ hasText: /loading/i })).toHaveCount(1);
    await expect(section.getByRole("progressbar")).toHaveCount(0);
    holdScopes.resolve();

    await expect(section.getByRole("combobox", { name: /^Program scope/ })).toBeVisible();
    await expect(section.locator('[aria-busy="true"]')).toBeVisible();
    await expect(section.getByRole("status").filter({ hasText: /loading/i })).toHaveCount(1);
    await expect(section.getByRole("progressbar")).toHaveCount(0);
  } finally {
    holdScopes.resolve();
    holdReadiness.resolve();
  }

  await expect(section.getByRole("link", { name: controlCurrent.title, exact: true })).toBeVisible();
  await expect(section.locator('[aria-busy="true"]')).toHaveCount(0);
  const terms = section.getByRole("term");
  expect(await terms.count()).toBeLessThanOrEqual(5);
  await expect(terms).toHaveCount(5);

  const row = section.getByRole("list", { name: "Scoped controls", exact: true }).getByRole("listitem").first();
  await expect(row).toContainText("Priya Shah");
  await expect(row).toContainText("Owner");
  await expect(row).toContainText("Revision 2");
  await expect(row).toContainText("Current");
  await expect(row).toContainText("Checks passed");
});

test("keeps the last readiness on a failed manual refresh with a titled banner and recovers on Retry", async ({ page }) => {
  await mockOverviewShell(page);
  let scopeReads = 0;
  let readinessReads = 0;
  const refreshedAsOf = "2026-12-03T10:30:00Z";

  await page.route(scopeCatalogPath, (route) => {
    scopeReads += 1;
    if (scopeReads === 1) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    return route.fulfill({ json: { access: actor, entries: [primaryScope], nextBefore: null } });
  });
  await page.route(readinessPath, (route) => {
    readinessReads += 1;
    if (readinessReads === 2) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    if (readinessReads === 3) {
      return route.fulfill({
        json: readinessPayload(
          primaryScope,
          { currentEvidence: 2, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
          [controlCurrent, controlFourth],
          null,
          refreshedAsOf,
        ),
      });
    }
    return route.fulfill({
      json: readinessPayload(
        primaryScope,
        { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
        [controlCurrent],
      ),
    });
  });

  await page.goto("/");
  const section = panel(page);
  const scopeError = titledAlert(page, section, /could not load program scope/i);
  await expect(scopeError).toBeVisible();
  await section
    .locator(".astryx-banner")
    .filter({ has: page.getByRole("heading", { level: 3, name: /could not load program scope/i }) })
    .getByRole("button", { name: "Retry", exact: true })
    .click();

  await expect(section.getByRole("link", { name: controlCurrent.title, exact: true })).toBeVisible();
  await expect(section.locator(`time[datetime="${asOf}"]`)).toBeVisible();

  await section.getByRole("button", { name: "Refresh scoped evidence", exact: true }).click();
  const refreshAlert = titledAlert(page, section, /could not refresh scoped control evidence/i);
  await expect(refreshAlert).toBeVisible();
  await expect(section.getByRole("link", { name: controlCurrent.title, exact: true })).toBeVisible();
  await expect(section.locator(`time[datetime="${asOf}"]`)).toBeVisible();

  await section
    .locator(".astryx-banner")
    .filter({ has: page.getByRole("heading", { level: 3, name: /could not refresh scoped control evidence/i }) })
    .getByRole("button", { name: "Retry", exact: true })
    .click();
  await expect(section.getByRole("alert")).toHaveCount(0);
  await expect(section.getByRole("link", { name: controlFourth.title, exact: true })).toBeVisible();
  await expect(section.locator(`time[datetime="${refreshedAsOf}"]`)).toBeVisible();
});

test("shows badges only for Failed and Insufficient evidence check outcomes in the strip and control rows", async ({ page }) => {
  await mockOverviewShell(page);
  const priya = person(actor.memberId, "Priya Shah");
  const controls: ScopeEvidenceControl[] = [
    {
      ...controlCurrent,
      id: "9007199254741005",
      title: "Production change approvals",
      owner: priya,
      hasCurrentManualEvidence: false,
      hasCurrentCheckEvidence: true,
      currentCheckOutcomes: { passed: 1, failed: 1, insufficientEvidence: 0, notApplicable: 0, notReported: 0 },
      freshness: { state: "current", date: "2026-12-01" },
      evidenced: false,
    },
    {
      ...controlEarlierOnly,
      id: "9007199254741003",
      title: "Branch protection review",
      ownerMemberId: actor.memberId,
      ownerActive: true,
      owner: priya,
      evidenceStatus: "current",
      hasCurrentManualEvidence: false,
      hasCurrentCheckEvidence: true,
      currentCheckOutcomes: { passed: 0, failed: 0, insufficientEvidence: 1, notApplicable: 0, notReported: 0 },
      freshness: { state: "current", date: "2026-12-01" },
      evidenced: false,
    },
    {
      ...controlMissing,
      id: "9007199254741001",
      title: "Automated backup verification",
      owner: priya,
      evidenceStatus: "current",
      hasCurrentManualEvidence: false,
      hasCurrentCheckEvidence: true,
      currentCheckOutcomes: { passed: 2, failed: 0, insufficientEvidence: 0, notApplicable: 0, notReported: 0 },
      freshness: { state: "current", date: "2026-12-01" },
      evidenced: true,
    },
    {
      ...controlFourth,
      id: "9007199254740999",
      title: "Excluded legacy cluster check",
      owner: priya,
      evidenceStatus: "none",
      hasCurrentManualEvidence: false,
      hasCurrentCheckEvidence: false,
      currentCheckOutcomes: { passed: 0, failed: 0, insufficientEvidence: 0, notApplicable: 1, notReported: 0 },
      freshness: { state: "never_provided", date: null },
      evidenced: false,
    },
  ];

  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries: [primaryScope], nextBefore: null } }),
  );
  await page.route(readinessPath, (route) =>
    route.fulfill({
      json: readinessPayload(
        primaryScope,
        {
          currentEvidence: 3,
          staleEvidence: 0,
          earlierEvidenceOnly: 0,
          noEvidence: 1,
          earlierScopeOnly: 0,
          currentCheckOutcomes: { passed: 3, failed: 1, insufficientEvidence: 1, notApplicable: 1, notReported: 0 },
          freshness: { current: 3, dueSoon: 0, stale: 0, neverProvided: 1, evidenced: 1, checkNotPassing: 2 },
        },
        controls,
      ),
    }),
  );

  await page.goto("/");
  const section = panel(page);
  const outcomesFact = section.getByRole("term").filter({ hasText: /^Pinned check outcomes$/ }).locator("+ dd");
  await expect(outcomesFact.locator('[data-status-form="badge"]')).toHaveText(["Failed", "Insufficient evidence"]);
  await expect(outcomesFact).toContainText("Passed");
  await expect(outcomesFact).toContainText("Not applicable");

  const rows = section.getByRole("list", { name: "Scoped controls", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(4);
  await expect(rows.nth(0).locator('[data-status-form="badge"]')).toHaveText(["Failed"]);
  await expect(rows.nth(0)).toContainText("1 of 2 checks");
  await expect(rows.nth(0)).toContainText("Not counted as evidenced");
  await expect(rows.nth(1).locator('[data-status-form="badge"]')).toHaveText(["Insufficient evidence"]);
  await expect(rows.nth(1)).toContainText("1 of 1 check");
  await expect(rows.nth(1)).toContainText("Not counted as evidenced");
  await expect(rows.nth(2).locator('[data-status-form="badge"]')).toHaveCount(0);
  await expect(rows.nth(2).locator('[data-status-form="done"]')).toContainText("Checks passed");
  await expect(rows.nth(3).locator('[data-status-form="badge"]')).toHaveCount(0);
  await expect(rows.nth(3)).toContainText("Not applicable");

  const allBadges = await section.locator('[data-status-form="badge"]').allInnerTexts();
  expect(allBadges.map((text) => text.trim()).every((text) => text === "Failed" || text === "Insufficient evidence")).toBe(true);
});
