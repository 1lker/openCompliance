import type { Page, Route } from "@playwright/test";
import type { components } from "../../src/generated/schema";
import { person } from "./people";

type EvidenceItem = components["schemas"]["EvidenceItem"];

export const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } as const;
export const control = {
  id: "12", title: "Periodic access review",
  objective: "System owners review who has access on a schedule, remove what is no longer needed and record the review.",
  scope: "Production systems", ownerMemberId: operator.memberId, ownerActive: true,
  owner: { id: operator.memberId, displayName: "Priya Shah", active: true },
  applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-03-01",
  createdByMemberId: operator.memberId, createdAt: "2026-12-01T09:00:00Z",
  revision: 1, revisedByMemberId: operator.memberId, revisedBy: person(operator.memberId, "Priya Shah"),
  revisedAt: "2026-12-01T09:00:00Z",
} satisfies components["schemas"]["Control"];

const base = {
  revision: 1, status: "active", notApplicableReason: null, interval: null, requiredWhen: null, rule: null,
  dueOn: null, latestDocument: null, documentCount: 0,
  revisedBy: person(operator.memberId, "Priya Shah"), revisedAt: "2026-12-01T09:00:00Z",
} as const;

export const evidenceItems = [
  {
    ...base, id: "31", libraryItemId: "access-review/access-review-records", revision: 2,
    name: "Completed user access review for each in-scope system",
    description: "Dated review by the system owner of every account and role, with keep or remove decisions and sign-off.",
    type: "recurring", cadence: "periodic", interval: "quarterly", providingRole: "IT", need: "suggested",
    state: "stale", dueOn: "2026-09-30", documentCount: 1,
    latestDocument: { documentId: "7", title: "Q2 access review", version: 1, evidenceOn: "2026-06-30" },
  },
  {
    ...base, id: "32", libraryItemId: "access-review/review-population-source",
    name: "System-generated user list used for each review, with source and date",
    description: "The extract the reviewer worked from, showing it came from the system and was complete at that date.",
    type: "record", cadence: "when_it_happens", providingRole: "IT", need: "suggested",
    state: "current", documentCount: 1,
    latestDocument: { documentId: "8", title: "Okta user export", version: 1, evidenceOn: "2026-10-02" },
  },
  {
    ...base, id: "33", libraryItemId: "access-review/review-removals",
    name: "Evidence access flagged in a review was removed",
    description: "For each removal decided in the review, the change record or log entry showing it was done.",
    type: "record", cadence: "when_it_happens", providingRole: "IT", need: "suggested", state: "missing",
  },
  {
    ...base, id: "34", libraryItemId: null,
    name: "Signed approval of the review by the system owner",
    description: "The owner's sign-off that the review is complete.",
    type: "document", cadence: "when_it_happens", providingRole: "Security", need: "required", state: "missing",
  },
  {
    ...base, id: "35", libraryItemId: null, revision: 2, status: "not_applicable",
    notApplicableReason: "No production database accepts direct sign-in; access goes through the application only.",
    name: "Review of direct database accounts", description: "Accounts that sign in to production databases directly.",
    type: "record", cadence: "kept_current", providingRole: "Engineering", need: "suggested", state: "not_applicable",
    revisedBy: person("daniel-okafor", "Daniel Okafor"), revisedAt: "2026-11-20T10:00:00Z",
  },
] as const satisfies readonly EvidenceItem[];

export const offeredChange: components["schemas"]["EvidenceItemLibraryChange"] = {
  libraryItemId: "access-review/review-schedule", change: "added", itemId: null, adopted: null,
  shipped: {
    name: "Review schedule naming each in-scope system and its owner",
    description: "Which systems are reviewed, by whom and how often.",
    type: "document", cadence: "kept_current", interval: null, providingRole: "IT", need: "suggested",
    requiredWhen: null, rule: null,
  },
};

const [, , , , notApplicable] = evidenceItems;

type Revision = components["schemas"]["EvidenceItemRevision"];
type LibraryChange = components["schemas"]["EvidenceItemLibraryChange"];
export type Write = { path: string; body: Record<string, unknown> };

// The history of the not-applicable item, newest first.
export const itemHistory: Revision[] = [
  {
    revision: 2, definition: { ...definition(notApplicable) }, status: "not_applicable",
    notApplicableReason: notApplicable.notApplicableReason, revisedBy: notApplicable.revisedBy, revisedAt: notApplicable.revisedAt,
  },
  {
    revision: 1, definition: { ...definition(notApplicable) }, status: "active", notApplicableReason: null,
    revisedBy: person(operator.memberId, "Priya Shah"), revisedAt: "2026-12-01T09:00:00Z",
  },
];

function definition(item: EvidenceItem): components["schemas"]["EvidenceItemDefinition"] {
  const { name, description, type, cadence, interval, providingRole, need, requiredWhen, rule } = item;
  return { name, description, type, cadence, interval, providingRole, need, requiredWhen, rule };
}

/** How a write is answered instead of with the item: an HTTP failure, or an answer that never arrives. */
type Failure = { status: number; error: string } | "lost";

export type MockOptions = {
  /** What each read of the library changes answers, in order; the last answer repeats. */
  offered?: LibraryChange[][];
  /** Answers write number `index` (from 0) with a failure. */
  fail?: (write: Write, index: number) => Failure | undefined;
  /** Milliseconds each write waits before it is answered. */
  writeDelay?: number;
  /** Milliseconds each history read after the first waits. */
  historyDelay?: number;
  /** The control's reads answer 404 once a write has failed. */
  goneAfterFailure?: boolean;
  /** The items the control lists, when a spec needs others than `evidenceItems`. */
  items?: unknown[];
  /** The library changes answer, when a spec needs a malformed one. */
  libraryChanges?: unknown;
  /** The revisions an item's history answers, when a spec needs malformed ones. */
  revisions?: unknown[];
  /** The session of the member who opens the control, when a spec needs presets or capabilities. */
  session?: Record<string, unknown>;
};

/** What the mock has been asked so far. */
export type MockState = { libraryReads: number; historyReads: number };

export async function mockEvidenceItems(page: Page, writes: Write[] = [], options: MockOptions = {}): Promise<MockState> {
  const session = options.session ?? operator;
  const state: MockState = { libraryReads: 0, historyReads: 0 };
  const current = new Map<string, EvidenceItem>();
  const history = new Map<string, Revision[]>([[notApplicable.id, [...itemHistory]]]);
  const added: EvidenceItem[] = [];
  let gone = false;
  const answerFailure = async (route: Route, write: Write, index: number) => {
    const failure = options.fail?.(write, index);
    if (!failure) return false;
    if (options.goneAfterFailure) gone = true;
    if (failure === "lost") await route.abort("failed");
    else await route.fulfill({ status: failure.status, json: { error: failure.error } });
    return true;
  };
  const notFound = (route: Route) => route.fulfill({ status: 404, json: { error: "not_found" } });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: session }));
  await page.route((url) => url.pathname === "/api/checks" || url.pathname === "/api/check-summaries",
    (route) => route.fulfill({ json: { access: session, checks: [], nextCursor: null } }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: session, controls: [control], nextBefore: null, hasMore: false, owners: [] },
  }));
  await page.route(/\/api\/controls\/12\/revisions(?:\?|$)/, (route) =>
    gone ? notFound(route) : route.fulfill({ json: { access: session, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: session, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: session, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: session, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: session, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: session, configuredAccountId: null, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: session, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
  await page.route("**/api/controls/12/policies*", (route) => route.fulfill({ json: { access: session, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes", async (route) => {
    if (route.request().method() === "POST") {
      const write = { path: "library-changes", body: route.request().postDataJSON() };
      writes.push(write);
      if (options.writeDelay) await new Promise((resolve) => setTimeout(resolve, options.writeDelay));
      if (await answerFailure(route, write, writes.length - 1)) return;
      return route.fulfill({ status: 201, json: { access: session, version: 1, changes: [] } });
    }
    if (gone) return notFound(route);
    const reads = options.offered ?? [[offeredChange]];
    const changes = reads[Math.min(state.libraryReads, reads.length - 1)];
    state.libraryReads += 1;
    return route.fulfill({ json: options.libraryChanges ?? { access: session, version: 1, changes } });
  });
  await page.route("**/api/controls/12/evidence-items/*/*", async (route) => {
    const [, , , , , itemId, kind] = new URL(route.request().url()).pathname.split("/");
    const found = current.get(itemId ?? "") ?? evidenceItems.find(({ id }) => id === itemId)!;
    if (route.request().method() === "GET") {
      if (gone) return notFound(route);
      state.historyReads += 1;
      if (options.historyDelay && state.historyReads > 1) await new Promise((resolve) => setTimeout(resolve, options.historyDelay));
      const revisions = options.revisions
        ?? history.get(itemId ?? "")
        ?? [{ revision: found.revision, definition: definition(found), status: found.status, notApplicableReason: found.notApplicableReason,
          revisedBy: found.revisedBy, revisedAt: found.revisedAt } satisfies Revision];
      return route.fulfill({ json: { access: session, revisions, nextBefore: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const write = { path: kind ?? "", body };
    writes.push(write);
    if (options.writeDelay) await new Promise((resolve) => setTimeout(resolve, options.writeDelay));
    if (await answerFailure(route, write, writes.length - 1)) return;
    const next = kind === "revisions"
      ? { ...found, ...definitionFields(body), revision: found.revision + 1, status: body.status, notApplicableReason: body.notApplicableReason,
        state: body.status === "not_applicable" ? "not_applicable" : found.state === "not_applicable" ? "missing" : found.state }
      : { ...found, state: "current", documentCount: found.documentCount + 1,
        latestDocument: { documentId: body.documentId, title: "Q3 removals log", version: body.version, evidenceOn: body.evidenceOn } };
    current.set(itemId ?? "", next as EvidenceItem);
    if (kind === "revisions") {
      history.set(itemId ?? "", [{
        revision: next.revision, definition: definition(next as EvidenceItem), status: body.status as Revision["status"],
        notApplicableReason: (body.notApplicableReason as string | null) ?? null, revisedBy: person(operator.memberId, "Priya Shah"),
        revisedAt: "2026-12-05T10:00:00Z",
      }, ...(history.get(itemId ?? "") ?? [])]);
    }
    return route.fulfill({ status: 201, json: { access: session, item: next } });
  });
  await page.route("**/api/controls/12/evidence-items", async (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      const write = { path: "items", body };
      writes.push(write);
      if (options.writeDelay) await new Promise((resolve) => setTimeout(resolve, options.writeDelay));
      if (await answerFailure(route, write, writes.length - 1)) return;
      const item = {
        ...evidenceItems[3], ...definitionFields(body), id: String(40 + added.length), libraryItemId: null, revision: 1,
        status: "active", state: "missing", notApplicableReason: null, documentCount: 0, latestDocument: null,
      } as EvidenceItem;
      added.push(item);
      return route.fulfill({ status: 201, json: { access: session, item } });
    }
    if (gone) return notFound(route);
    return route.fulfill({ json: { access: session, items: [...(options.items ?? evidenceItems), ...added], nextAfter: null } });
  });
  await page.route("**/api/documents", (route) => route.fulfill({
    json: { access: session, documents: [{ id: "9", title: "Q3 removals log" }], total: 1, nextBefore: null,
      limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } },
  }));
  await page.route("**/api/documents/9", (route) => route.fulfill({
    json: { access: session, document: { id: "9", title: "Q3 removals log" }, nextBefore: null,
      limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] },
      versions: [{ version: 1, digest: `sha256:${"5c".repeat(32)}`, sizeBytes: 20411, contentType: "application/pdf",
        fileName: "removals-q3.pdf", uploadedByMemberId: operator.memberId, uploadedAt: "2026-10-03T08:00:00Z" }] },
  }));
  return state;
}

/** The definition fields a write carries, as the item holds them afterwards. */
function definitionFields(body: Record<string, unknown>) {
  const { name, description, type, cadence, interval, providingRole, need, requiredWhen, rule } = body;
  return { name, description, type, cadence, interval, providingRole, need, requiredWhen, rule };
}

export async function openControl(page: Page) {
  await page.goto(`/controls/${control.id}`);
  return page.getByRole("region", { name: "Evidence items", exact: true });
}

