import type { Page } from "@playwright/test";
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

// The history of the not-applicable item, newest first.
export const itemHistory: components["schemas"]["EvidenceItemRevision"][] = [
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

export async function mockEvidenceItems(page: Page, writes: { path: string; body: Record<string, unknown> }[] = []) {
  const current = new Map<string, EvidenceItem>();
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route((url) => url.pathname === "/api/checks" || url.pathname === "/api/check-summaries",
    (route) => route.fulfill({ json: { access: operator, checks: [], nextCursor: null } }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/policies*", (route) => route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes", (route) => {
    if (route.request().method() === "POST") {
      writes.push({ path: "library-changes", body: route.request().postDataJSON() });
      return route.fulfill({ status: 201, json: { access: operator, version: 1, changes: [] } });
    }
    return route.fulfill({ json: { access: operator, version: 1, changes: [offeredChange] } });
  });
  await page.route("**/api/controls/12/evidence-items/*/*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, revisions: itemHistory, nextBefore: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const [, , , , , itemId, kind] = new URL(route.request().url()).pathname.split("/");
    writes.push({ path: kind ?? "", body });
    const item = current.get(itemId ?? "") ?? evidenceItems.find(({ id }) => id === itemId)!;
    const next = kind === "revisions"
      ? { ...item, revision: item.revision + 1, status: body.status, notApplicableReason: body.notApplicableReason,
        state: body.status === "not_applicable" ? "not_applicable" : item.state === "not_applicable" ? "missing" : item.state }
      : { ...item, state: "current", documentCount: item.documentCount + 1,
        latestDocument: { documentId: body.documentId, title: "Q3 removals log", version: body.version, evidenceOn: body.evidenceOn } };
    current.set(itemId ?? "", next as EvidenceItem);
    return route.fulfill({ status: 201, json: { access: operator, item: next } });
  });
  await page.route("**/api/controls/12/evidence-items", (route) => route.fulfill({
    json: { access: operator, items: evidenceItems, nextAfter: null },
  }));
  await page.route("**/api/documents", (route) => route.fulfill({
    json: { access: operator, documents: [{ id: "9", title: "Q3 removals log" }], total: 1, nextBefore: null,
      limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } },
  }));
  await page.route("**/api/documents/9", (route) => route.fulfill({
    json: { access: operator, document: { id: "9", title: "Q3 removals log" }, nextBefore: null,
      limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] },
      versions: [{ version: 1, digest: `sha256:${"5c".repeat(32)}`, sizeBytes: 20411, contentType: "application/pdf",
        fileName: "removals-q3.pdf", uploadedByMemberId: operator.memberId, uploadedAt: "2026-10-03T08:00:00Z" }] },
  }));
}

export async function openControl(page: Page) {
  await page.goto("/?view=controls");
  await page.getByRole("button", { name: control.title, exact: true }).click();
  return page.getByRole("region", { name: "Evidence items", exact: true });
}

