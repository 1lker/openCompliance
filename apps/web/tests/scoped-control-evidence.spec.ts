import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import type {
  ControlEvidenceReadiness,
  ScopeEvidenceControl,
  ScopeEvidenceCounts,
} from "../src/scoped-control-evidence/transport";
import { person } from "./support/people";

type EvidenceRequest = import("../src/controls/evidenceRequestTransport").EvidenceRequest;

const actor = { workspaceId: "scope-readiness-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;

function scopeEntry(entry: Pick<ScopeRegisterEntry, "id" | "kind" | "name" | "description">): ScopeRegisterEntry {
  return {
    ...entry,
    createdAt: "2026-11-20T09:00:00Z",
    createdByMemberId: actor.memberId,
    createdBy: person(actor.memberId, "Priya Shah"),
    revision: 1,
    revisedAt: "2026-11-20T09:00:00Z",
    revisedByMemberId: actor.memberId,
    revisedBy: person(actor.memberId, "Priya Shah"),
    status: "active",
    latestPeriodId: "7",
    inScopeFrom: "2026-11-20",
    retiredOn: null,
    linkedControls: 3,
    linkedRisks: 0,
  };
}

const primaryScope = scopeEntry({
  id: "9007199254740995",
  kind: "system",
  name: "Core payments",
  description: "Handles production settlement.",
});

const secondScope = scopeEntry({
  id: "9007199254740991",
  kind: "environment",
  name: "Staging environment",
  description: "Isolated staging environment.",
});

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

const controlFifth: ScopeEvidenceControl = { ...controlFourth, id: "9007199254740997", title: "Review vendor access" };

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
  entry: ScopeRegisterEntry,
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

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined = () => actor) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

/** Program scope's register and the record behind each entry, which is all an entry's peek reads besides its evidence. */
async function mockScopeEntries(page: Page, entries: ScopeRegisterEntry[] = [primaryScope]) {
  await page.route(scopeCatalogPath, (route) =>
    route.fulfill({ json: { access: actor, entries, nextBefore: null } }),
  );
  for (const entry of entries) {
    await page.route(`**/api/program/scope/${entry.id}`, (route) => route.fulfill({
      json: {
        access: actor,
        entry,
        periods: [{
          id: entry.latestPeriodId, inScopeFrom: entry.inScopeFrom, enteredAt: entry.createdAt,
          enteredByMemberId: actor.memberId, enteredBy: person(actor.memberId, "Priya Shah"),
          entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
        }],
      },
    }));
    await page.route(`**/api/program/scope/${entry.id}/revisions`, (route) => route.fulfill({
      json: {
        access: actor,
        revisions: [{
          revision: 1, name: entry.name, description: entry.description, revisedAt: entry.revisedAt,
          revisedByMemberId: actor.memberId, revisedBy: person(actor.memberId, "Priya Shah"),
        }],
        nextBefore: null,
      },
    }));
    await page.route(`**/api/program/scope/${entry.id}/open-work`, (route) =>
      route.fulfill({ json: { access: actor, evidenceRequests: [], openEvidenceRequests: 0 } }));
  }
}

function peekOf(page: Page, entry: ScopeRegisterEntry): Locator {
  return page.getByRole("dialog", { name: entry.name, exact: true });
}

function evidenceOf(page: Page, entry: ScopeRegisterEntry): Locator {
  return peekOf(page, entry).getByRole("region", { name: "Control evidence", exact: true });
}

/** Opens Settings › Program scope on the entry's peek and returns the peek's "Control evidence" block. */
async function openEvidence(page: Page, entry: ScopeRegisterEntry = primaryScope): Promise<Locator> {
  await page.goto(`/program-scope?entry=${entry.id}`);
  const block = evidenceOf(page, entry);
  await expect(block).toBeVisible();
  return block;
}

/** The value of one fact in the block, by its label. */
function fact(block: Locator, label: string): Locator {
  return block.getByRole("term").filter({ hasText: new RegExp(`^${label}$`) }).locator("+ dd");
}

function scopedRows(block: Locator): Locator {
  return block.getByRole("list", { name: "Scoped controls", exact: true }).getByRole("listitem");
}

function scopedLinks(block: Locator): Locator {
  return block.getByRole("list", { name: "Scoped controls", exact: true }).getByRole("link");
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((release) => {
    resolve = release;
  });
  return { promise, resolve };
}

test("lists a scope entry's controls with every evidence fact, and names the way on when none count", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page, [primaryScope, secondScope]);
  const readinessReads: Array<{ scopeEntryId: string | null; before: string | null }> = [];

  await page.route(readinessPath, (route) => {
    const query = new URL(route.request().url()).searchParams;
    const scopeEntryId = query.get("scopeEntryId");
    readinessReads.push({ scopeEntryId, before: query.get("before") });
    if (scopeEntryId === secondScope.id) {
      return route.fulfill({
        json: readinessPayload(
          secondScope,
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

  const block = await openEvidence(page);
  await expect(block.locator(`time[datetime="${asOf}"]`)).toBeVisible();
  await expect(fact(block, "Current evidence")).toHaveText("1 of 3");
  await expect(fact(block, "Earlier-revision evidence only")).toHaveText("1");
  await expect(fact(block, "Missing evidence")).toHaveText("1");
  await expect(fact(block, "Scope links on older revisions only")).toHaveText("1");
  await expect(fact(block, "As of")).toContainText("2026");

  const rows = scopedRows(block);
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("Manual and check evidence");
  await expect(rows.nth(0)).toContainText("Revision 2");
  await expect(rows.nth(1)).toContainText("Evidence on earlier revision only");
  await expect(rows.nth(1)).toContainText("Unknown member");
  await expect(rows.nth(1)).not.toContainText(controlEarlierOnly.ownerMemberId);
  await expect(rows.nth(1)).toContainText("Owner");
  await expect(rows.nth(1)).toContainText("Revision 3");
  await expect(rows.nth(1)).toContainText("No longer an operator");
  await expect(rows.nth(1)).not.toContainText("Left the workspace");
  await expect(rows.nth(2)).toContainText("No recorded evidence");
  await expect(rows.nth(2)).toContainText("Revision 1");
  expect(readinessReads).toEqual([{ scopeEntryId: primaryScope.id, before: null }]);

  await peekOf(page, primaryScope).getByRole("button", { name: "Next", exact: true }).click();
  const second = evidenceOf(page, secondScope);
  await expect(second).toContainText("2 applicable controls");
  await expect(second.getByRole("link", { name: "Controls", exact: true })).toHaveAttribute("href", "/controls");
  await expect(fact(second, "Scope links on older revisions only")).toHaveText("2");
  await expect(second.locator('time[datetime="2026-12-03T09:16:00Z"]')).toBeVisible();
  await expect(scopedRows(second)).toHaveCount(0);
  expect(readinessReads).toEqual([
    { scopeEntryId: primaryScope.id, before: null },
    { scopeEntryId: secondScope.id, before: null },
  ]);
});

test("says that no controls are linked to a scope entry and points to Controls", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  await page.route(readinessPath, (route) =>
    route.fulfill({
      json: readinessPayload(
        primaryScope,
        { currentEvidence: 0, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
        [],
      ),
    }),
  );

  const block = await openEvidence(page);
  await expect(block).toContainText("No controls are linked to this scope entry yet.");
  await expect(block.getByRole("link", { name: "Controls", exact: true })).toHaveAttribute("href", "/controls");
  await expect(fact(block, "Current evidence")).toHaveText("0 of 0");
  await expect(fact(block, "Missing evidence")).toHaveText("0");
  await expect(block.getByRole("alert")).toHaveCount(0);
});

test("names each scoped control's owner and says why they can no longer own it", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  const stillMember: ScopeEvidenceControl = {
    ...controlEarlierOnly, ownerMemberId: "marco-alvarez", ownerActive: false, owner: person("marco-alvarez", "Marco Alvarez"),
  };
  const left: ScopeEvidenceControl = {
    ...controlMissing, ownerMemberId: "sam-okafor", ownerActive: false, owner: person("sam-okafor", "Sam Okafor", false),
  };
  const operator: ScopeEvidenceControl = { ...controlCurrent, owner: person(actor.memberId, "Priya Shah") };
  await page.route(readinessPath, (route) =>
    route.fulfill({
      json: readinessPayload(
        primaryScope,
        { currentEvidence: 1, earlierEvidenceOnly: 1, noEvidence: 1, earlierScopeOnly: 0 },
        [operator, stillMember, left],
      ),
    }),
  );

  const block = await openEvidence(page);
  const rows = scopedRows(block);
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("Priya Shah");
  await expect(rows.nth(0)).not.toContainText(/No longer an operator|Left the workspace/);
  await expect(rows.nth(1)).toContainText("Marco Alvarez");
  await expect(rows.nth(1)).toContainText("No longer an operator");
  await expect(rows.nth(1)).not.toContainText("Left the workspace");
  await expect(rows.nth(2)).toContainText("Sam Okafor");
  await expect(rows.nth(2)).toContainText("Left the workspace");
  await expect(rows.nth(2)).not.toContainText("No longer an operator");
  await expect(block).not.toContainText("marco-alvarez");
});

test("a scoped control whose only pinned check was not applicable is listed with the pin counted, and the scope stays shown", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  const outcomes = { passed: 0, failed: 0, insufficientEvidence: 0, notApplicable: 1 };
  const notApplicableOnly: ScopeEvidenceControl = {
    ...controlMissing,
    owner: person(actor.memberId, "Priya Shah"),
    currentCheckOutcomes: outcomes,
    freshness: { state: "never_provided", date: null },
    evidenced: false,
  };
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

  const block = await openEvidence(page);
  const rows = scopedRows(block);
  await expect(rows).toHaveCount(1);
  await expect(rows.first().getByRole("link", { name: controlMissing.title, exact: true })).toBeVisible();
  await expect(rows.first()).toContainText("Not applicable");
  await expect(rows.first()).toContainText("1");
  await expect(fact(block, "Evidenced")).toHaveText("0 of 1");
  await expect(fact(block, "Never provided")).toHaveText("1");
  await expect(block.getByRole("alert")).toHaveCount(0);
});

test("a scoped control whose passed check's custom rule is not reported is counted as not reported and not evidenced", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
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

  const block = await openEvidence(page);
  const rows = scopedRows(block);
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("Not reported");
  await expect(rows.first()).toContainText("1 of 1 check");
  await expect(rows.first()).toContainText("Not counted as evidenced");
  await expect(fact(block, "Evidenced")).toHaveText("0 of 1");
  await expect(fact(block, "Held back by checks")).toHaveText("1");
  await expect(block.getByRole("alert")).toHaveCount(0);
});

test("rejects a scoped control readiness payload whose notReported presence differs between the scope and a control row", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  let scopeHasNotReported = true;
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

  const block = await openEvidence(page);
  await expect(block.getByRole("alert")).toBeVisible();
  await expect(block.getByRole("link", { name: controlCurrent.title })).toHaveCount(0);

  scopeHasNotReported = false;
  await page.reload();
  await expect(block.getByRole("alert")).toBeVisible();
  await expect(block.getByRole("link", { name: controlCurrent.title })).toHaveCount(0);
});

test("opens authorized control detail by keyboard, flags a changed revision, and preserves the evidence-request route", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  let genericCatalogueReads = 0;
  let serverRevision = 2;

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
  await page.route(`**/api/controls/${controlCurrent.id}/evidence-items*`, (route) =>
    route.fulfill({ json: { access: actor, items: [], nextAfter: null } }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/evidence-items/library-changes*`, (route) =>
    route.fulfill({ json: { access: actor, version: 1, changes: [] } }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/evidence-links*`, (route) =>
    route.fulfill({ json: { access: actor, links: [], nextBefore: null } }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/evidence-requests*`, (route) =>
    route.fulfill({ json: { access: actor, requests: [], nextBefore: null } }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/manual-evidence*`, (route) =>
    route.fulfill({ json: { access: actor, evidence: [], nextBefore: null } }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/document-pins*`, (route) =>
    route.fulfill({ json: { access: actor, pins: [], nextBefore: null } }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/prowler-evidence*`, (route) =>
    route.fulfill({ json: { access: actor, configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/prowler-findings*`, (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: actor, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
  await page.route(`**/api/controls/${controlCurrent.id}/evidence-requests/${sampleRequest.id}`, (route) =>
    route.fulfill({ json: { access: actor, request: sampleRequest } }),
  );

  const block = await openEvidence(page);
  const link = block.getByRole("link", { name: controlCurrent.title, exact: true });
  await expect(link).toHaveAttribute("href", `/controls/${controlCurrent.id}?revision=2`);
  await link.press("Enter");

  const detailHeading = page.getByRole("heading", { level: 1, name: detailControl.title, exact: true });
  await expect(detailHeading).toBeFocused();
  await expect(page.getByText(/^Revision 2\b/)).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: "The control revision changed" })).toHaveCount(0);

  await expect(page.getByRole("region", { name: "Evidence items", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Manual evidence", exact: true })).toHaveCount(0);

  await page.goBack();
  await expect(block).toBeVisible();

  serverRevision = 4;
  await block.getByRole("link", { name: controlCurrent.title, exact: true }).press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: "Enforce production approvals v4", exact: true })).toBeFocused();
  const changedBanner = page.getByRole("alert").filter({ hasText: "The control revision changed" });
  await expect(changedBanner).toBeVisible();
  await expect(changedBanner).toContainText("Opened from revision 2. Showing current revision 4.");

  await page.goto(`/?view=controls&control=${controlCurrent.id}&request=${sampleRequest.id}`);
  await expect(page.getByRole("heading", { name: sampleRequest.prompt, exact: true })).toBeVisible();

  await page.goto(`/?view=controls&control=${controlCurrent.id}&request=${sampleRequest.id}&request=5`);
  await expect(page.getByRole("heading", { name: "Evidence request not found", exact: true })).toBeVisible();
  expect(genericCatalogueReads).toBe(0);
});

test("opens a scoped control from anywhere on its row, and Back returns to the entry's control evidence", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  await page.route(readinessPath, (route) =>
    route.fulfill({
      json: readinessPayload(
        primaryScope,
        { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
        [{ ...controlCurrent, owner: person(actor.memberId, "Priya Shah") }],
      ),
    }),
  );
  await page.route(`**/api/controls/${controlCurrent.id}/revisions`, (route) =>
    route.fulfill({ json: { access: actor, revisions: [detailControl], nextBefore: null } }),
  );

  const block = await openEvidence(page);
  await scopedRows(block).first().getByText("Priya Shah").click();
  await expect(page.getByRole("heading", { level: 1, name: controlCurrent.title, exact: true })).toBeFocused();

  await page.goBack();
  await expect(scopedLinks(block)).toHaveText([controlCurrent.title]);
});

test("pages through scoped controls one page at a time, starts over when the counts move, and keeps keyboard focus across a slow page", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  const heldLastPage = deferred();
  let reads = 0;
  let countsMoved = false;
  const initial = { currentEvidence: 2, earlierEvidenceOnly: 1, noEvidence: 1, earlierScopeOnly: 0 };
  const after = { currentEvidence: 3, earlierEvidenceOnly: 1, noEvidence: 1, earlierScopeOnly: 0 };

  await page.route(readinessPath, async (route) => {
    const cursor = new URL(route.request().url()).searchParams.get("before");
    reads += 1;
    if (reads === 1) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    if (!cursor) {
      return route.fulfill({
        json: readinessPayload(
          primaryScope,
          countsMoved ? after : initial,
          [controlCurrent, controlEarlierOnly],
          controlEarlierOnly.id,
        ),
      });
    }
    if (cursor === controlEarlierOnly.id) {
      // The first time, the scope gained a control between the two reads, so the rows read so far no longer add up.
      countsMoved = true;
      return route.fulfill({
        json: readinessPayload(primaryScope, after, [controlMissing], controlMissing.id),
      });
    }
    await heldLastPage.promise;
    return route.fulfill({
      json: readinessPayload(primaryScope, after, [controlFourth, controlFifth], null),
    });
  });

  const block = await openEvidence(page);
  await expect(block.getByRole("alert")).toBeVisible();
  await expect(scopedRows(block)).toHaveCount(0);
  await block.getByRole("button", { name: "Retry", exact: true }).press("Enter");
  await expect(scopedLinks(block)).toHaveText([controlCurrent.title, controlEarlierOnly.title]);

  const next = block.getByRole("button", { name: "Go to next page", exact: true });
  const previous = block.getByRole("button", { name: "Go to previous page", exact: true });
  await expect(previous).toBeDisabled();
  await next.press("Enter");
  await expect(fact(block, "Missing evidence")).toHaveText("1");
  await expect(fact(block, "Current evidence")).toHaveText("3 of 5");
  await expect(scopedLinks(block)).toHaveText([controlCurrent.title, controlEarlierOnly.title]);
  await expect(next).toBeFocused();

  await next.press("Enter");
  await expect(scopedLinks(block)).toHaveText([controlMissing.title]);
  await expect(next).toBeFocused();

  await previous.press("Enter");
  await expect(scopedLinks(block)).toHaveText([controlCurrent.title, controlEarlierOnly.title]);
  await expect(previous).toBeFocused();
  await next.press("Enter");
  await expect(scopedLinks(block)).toHaveText([controlMissing.title]);

  const lastPageRequest = page.waitForRequest((req) => readinessPath.test(req.url())
    && new URL(req.url()).searchParams.get("before") === controlMissing.id);
  const close = peekOf(page, primaryScope).getByRole("button", { name: "Back to Program scope", exact: true });
  try {
    await next.press("Enter");
    await lastPageRequest;
    await close.focus();
  } finally {
    heldLastPage.resolve();
  }
  await expect(scopedLinks(block)).toHaveText([controlFourth.title, controlFifth.title]);
  await expect(close).toBeFocused();
  await expect(next).toBeDisabled();
});

test("a scoped controls page that fails offers Retry where the pager is, with the page read last above it", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  const counts = { currentEvidence: 2, earlierEvidenceOnly: 0, noEvidence: 1, earlierScopeOnly: 0 };
  let secondPageFailures = 1;
  await page.route(readinessPath, (route) => {
    const cursor = new URL(route.request().url()).searchParams.get("before");
    if (!cursor) {
      return route.fulfill({ json: readinessPayload(primaryScope, counts, [controlCurrent, controlMissing], controlMissing.id) });
    }
    if (secondPageFailures-- > 0) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: readinessPayload(primaryScope, counts, [controlFourth], null) });
  });

  const block = await openEvidence(page);
  await expect(scopedLinks(block)).toHaveText([controlCurrent.title, controlMissing.title]);
  await block.getByRole("button", { name: "Go to next page", exact: true }).click();
  const retry = block.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(scopedLinks(block)).toHaveText([controlCurrent.title, controlMissing.title]);
  await expect(fact(block, "Missing evidence")).toHaveText("1");

  await retry.click();
  await expect(scopedLinks(block)).toHaveText([controlFourth.title]);
  await expect(retry).toHaveCount(0);
  await block.getByRole("button", { name: "Go to previous page", exact: true }).click();
  await expect(scopedLinks(block)).toHaveText([controlCurrent.title, controlMissing.title]);
});

test("a refresh puts the controls back on the first page", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  let reads = 0;
  await page.route(readinessPath, (route) => {
    const cursor = new URL(route.request().url()).searchParams.get("before");
    reads += 1;
    const counts = reads > 2
      ? { currentEvidence: 3, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 }
      : { currentEvidence: 2, earlierEvidenceOnly: 0, noEvidence: 1, earlierScopeOnly: 0 };
    if (cursor) return route.fulfill({ json: readinessPayload(primaryScope, counts, [controlFourth], null) });
    return route.fulfill({
      json: reads > 2
        ? readinessPayload(primaryScope, counts, [controlCurrent, controlFourth, controlFifth], null)
        : readinessPayload(primaryScope, counts, [controlCurrent, controlMissing], controlMissing.id),
    });
  });

  const block = await openEvidence(page);
  await block.getByRole("button", { name: "Go to next page", exact: true }).click();
  await expect(scopedLinks(block)).toHaveText([controlFourth.title]);
  await block.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(scopedLinks(block)).toHaveText([controlCurrent.title, controlFourth.title, controlFifth.title]);
  await expect(block.getByRole("navigation", { name: "Scoped control pages" })).toHaveCount(0);
});

test("a read that ends after the peek moved to another scope entry does not replace that entry's controls", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page, [primaryScope, secondScope]);
  const heldRefresh = deferred();
  const refreshSettled = deferred();
  let primaryReads = 0;

  await page.route(readinessPath, async (route) => {
    const scopeEntryId = new URL(route.request().url()).searchParams.get("scopeEntryId");
    if (scopeEntryId === primaryScope.id) {
      primaryReads += 1;
      if (primaryReads === 2) {
        await heldRefresh.promise;
        try {
          await route.fulfill({
            json: readinessPayload(
              primaryScope,
              { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
              [controlCurrent],
            ),
          });
        } catch {
          // The peek moved on and cancelled this read.
        } finally {
          refreshSettled.resolve();
        }
        return;
      }
      return route.fulfill({
        json: readinessPayload(
          primaryScope,
          { currentEvidence: 1, earlierEvidenceOnly: 1, noEvidence: 0, earlierScopeOnly: 0 },
          [controlCurrent, controlEarlierOnly],
        ),
      });
    }
    return route.fulfill({
      json: readinessPayload(
        secondScope,
        { currentEvidence: 0, earlierEvidenceOnly: 0, noEvidence: 1, earlierScopeOnly: 0 },
        [controlMissing],
      ),
    });
  });

  const block = await openEvidence(page);
  await expect(scopedLinks(block)).toHaveText([controlCurrent.title, controlEarlierOnly.title]);

  const refreshRequest = page.waitForRequest(readinessPath);
  try {
    await block.getByRole("button", { name: "Refresh", exact: true }).press("Enter");
    await refreshRequest;
    await peekOf(page, primaryScope).getByRole("button", { name: "Next", exact: true }).click();
    await expect(scopedLinks(evidenceOf(page, secondScope))).toHaveText([controlMissing.title]);
  } finally {
    heldRefresh.resolve();
    await refreshSettled.promise;
  }
  await expect(scopedLinks(evidenceOf(page, secondScope))).toHaveText([controlMissing.title]);
});

test("opens only for an operator who may open Program scope, and reads no evidence for anyone else", async ({ page }) => {
  let access: WorkspaceAccess = actor;
  await mockSession(page, () => access);
  await mockScopeEntries(page);
  let readinessCalls = 0;
  await page.route(readinessPath, (route) => {
    readinessCalls += 1;
    return route.fulfill({
      json: readinessPayload(
        primaryScope,
        { currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
        [controlCurrent],
      ),
    });
  });

  const block = await openEvidence(page);
  await expect(block.getByRole("link", { name: controlCurrent.title, exact: true })).toBeVisible();
  expect(readinessCalls).toBe(1);

  for (const restricted of [
    { ...actor, role: "reviewer" as const },
    { ...actor, role: "tester" as const },
    { ...actor, workspaceId: "demo" },
    { ...actor, capabilities: [{ capability: "contribution" as const, reach: "own_controls" as const }] },
  ]) {
    access = restricted;
    await page.goto(`/program-scope?entry=${primaryScope.id}`);
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Control evidence", exact: true })).toHaveCount(0);
    expect(readinessCalls).toBe(1);
  }
});

test("shows a busy skeleton status on first load instead of a spinner, and keeps every fact in groups of at most five", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  const holdReadiness = deferred();
  const outcomes = { passed: 1, failed: 0, insufficientEvidence: 0, notApplicable: 0, notReported: 0 };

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

  await page.goto(`/program-scope?entry=${primaryScope.id}`);
  const block = evidenceOf(page, primaryScope);
  try {
    await expect(block.locator('[aria-busy="true"]')).toBeVisible();
    await expect(block.getByRole("status").filter({ hasText: /loading/i })).toHaveCount(1);
    await expect(block.getByRole("progressbar")).toHaveCount(0);
    await expect(block.getByRole("button", { name: "Refresh", exact: true })).toBeDisabled();
  } finally {
    holdReadiness.resolve();
  }

  await expect(block.getByRole("link", { name: controlCurrent.title, exact: true })).toBeVisible();
  await expect(block.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(block.getByRole("button", { name: "Refresh", exact: true })).toBeEnabled();

  // A count of zero stays a fact of its own, and the counts are not one run-on value.
  await expect(fact(block, "Evidenced")).toHaveText("1 of 1");
  await expect(fact(block, "Due soon")).toHaveText("0");
  await expect(fact(block, "Stale")).toHaveText("0");
  await expect(fact(block, "Never provided")).toHaveText("0");
  await expect(block.getByRole("term").filter({ hasText: /^Held back by checks$/ })).toHaveCount(0);
  await expect(fact(block, "Pinned check outcomes")).toContainText("Passed");
  await expect(fact(block, "Earlier-revision evidence only")).toHaveText("0");
  await expect(fact(block, "Missing evidence")).toHaveText("0");
  await expect(fact(block, "Scope links on older revisions only")).toHaveText("0");
  await expect(fact(block, "As of")).toContainText("2026");
  for (const group of await block.locator("dl").all()) {
    expect(await group.getByRole("term").count()).toBeLessThanOrEqual(5);
  }
  await expect(block.getByRole("term")).toHaveCount(9);

  const row = scopedRows(block).first();
  await expect(row).toContainText("Priya Shah");
  await expect(row).toContainText("Owner");
  await expect(row).toContainText("Revision 2");
  await expect(row).toContainText("Current");
  await expect(row).toContainText("Checks passed");
});

test("keeps the last readiness on a failed manual refresh and recovers on Retry", async ({ page }) => {
  await mockSession(page);
  await mockScopeEntries(page);
  let readinessReads = 0;
  const refreshedAsOf = "2026-12-03T10:30:00Z";

  await page.route(readinessPath, (route) => {
    readinessReads += 1;
    if (readinessReads === 2) return route.fulfill({ status: 500, json: { error: "unavailable" } });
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

  const block = await openEvidence(page);
  await expect(block.getByRole("link", { name: controlCurrent.title, exact: true })).toBeVisible();
  await expect(block.locator(`time[datetime="${asOf}"]`)).toBeVisible();

  await block.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(block.getByRole("status").filter({ hasText: "Control evidence could not be refreshed" })).toBeVisible();
  await expect(block.getByRole("alert")).toHaveCount(0);
  await expect(block.getByRole("link", { name: controlCurrent.title, exact: true })).toBeVisible();
  await expect(block.locator(`time[datetime="${asOf}"]`)).toBeVisible();

  await block.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(block.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(0);
  await expect(block.getByRole("link", { name: controlFourth.title, exact: true })).toBeVisible();
  await expect(block.locator(`time[datetime="${refreshedAsOf}"]`)).toBeVisible();
});
