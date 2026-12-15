import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { CHANGE_CATEGORY_LABELS, effectiveChecklist, emptyChecklist } from "../src/change-records/constants";
import type {
  ChangeEvidenceDocument,
  ChangeHistoryEvent,
  ChangeRecord,
  ChangeSettings,
  ChangeSystemChoice,
  CsvImportPreviewRow,
} from "../src/change-records/types";
import type { EvidenceDocument } from "../src/evidence-documents/transport";
import { person } from "./support/people";
import { dismissToasts, notifications } from "./support/toast";
import { expectBlockedWithDescribedReason, expectGroupUnanswered } from "./support/submitReason";

const workspaceId = "northwind-changes";
const programManagement = { capability: "program_management", reach: "workspace" } as const;
const approval = { capability: "approval", reach: "workspace" } as const;
const contribution = { capability: "contribution", reach: "workspace" } as const;

const operatorPriya: WorkspaceAccess = {
  workspaceId,
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [programManagement, approval, contribution],
};

const operatorAlex: WorkspaceAccess = {
  workspaceId,
  memberId: "alex-kim",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [programManagement, approval, contribution],
};

const participantSam: WorkspaceAccess = {
  workspaceId,
  memberId: "sam-lee",
  role: "participant",
};

const systemsFixture: ChangeSystemChoice[] = [
  { id: "10", name: "Production AWS Account", kind: "environment" },
  { id: "11", name: "Corporate IdP", kind: "system" },
];

const evidenceDocsFixture: EvidenceDocument[] = [
  {
    id: "501",
    title: "Firewall before-and-after export",
    classification: "internal",
    ownerMemberId: "priya-shah",
    owner: person("priya-shah", "Priya Shah"),
    createdByMemberId: "priya-shah",
    createdBy: person("priya-shah", "Priya Shah"),
    createdAt: "2026-12-01T09:00:00Z",
    versionCount: 2,
    currentVersion: {
      version: 2,
      digest: `sha256:${"a".repeat(64)}`,
      sizeBytes: 4096,
      contentType: "application/pdf",
      fileName: "firewall-diff-v2.pdf",
      uploadedByMemberId: "priya-shah",
      uploadedBy: person("priya-shah", "Priya Shah"),
      uploadedAt: "2026-12-02T10:00:00Z",
    },
  },
  {
    id: "502",
    title: "DNS zone verification screenshot",
    classification: "confidential",
    ownerMemberId: "alex-kim",
    owner: person("alex-kim", "Alex Kim"),
    createdByMemberId: "alex-kim",
    createdBy: person("alex-kim", "Alex Kim"),
    createdAt: "2026-12-03T11:00:00Z",
    versionCount: 1,
    currentVersion: {
      version: 1,
      digest: `sha256:${"b".repeat(64)}`,
      sizeBytes: 2048,
      contentType: "image/png",
      fileName: "dns-check.png",
      uploadedByMemberId: "alex-kim",
      uploadedBy: person("alex-kim", "Alex Kim"),
      uploadedAt: "2026-12-03T11:00:00Z",
    },
  },
];

function displayNameFor(memberId: string): string {
  if (memberId === "priya-shah") return "Priya Shah";
  if (memberId === "alex-kim") return "Alex Kim";
  if (memberId === "sam-lee") return "Sam Lee";
  return "Workspace Member";
}

function makeChange(overrides: Partial<ChangeRecord> = {}): ChangeRecord {
  return {
    id: "101",
    title: "Tighten production ingress firewall",
    description: "Restrict port 5432 ingress to private NAT gateway CIDRs.",
    systemScopeEntryId: "10",
    systemName: "Production AWS Account",
    systemKind: "environment",
    category: "cloud-console-and-iam",
    changeType: "normal",
    state: "draft",
    implementedWithoutApproval: false,
    requesterMemberId: "priya-shah",
    requester: person("priya-shah", "Priya Shah"),
    plannedAt: "2026-12-10T14:00:00Z",
    actualAt: null,
    riskImpactNote: "Limits direct database access; no expected outage.",
    testingNote: "Tested rule update in staging VPC.",
    rollbackPlan: "Re-attach previous security group rule set sg-prev-01.",
    linkedTicketRef: "OPS-412",
    checklist: emptyChecklist(),
    source: "manual",
    sourceName: null,
    importedAt: null,
    externalRef: null,
    submittedAt: null,
    submittedBy: null,
    approvedAt: null,
    approvedBy: null,
    approvalNote: null,
    rejectedAt: null,
    rejectedBy: null,
    rejectionReason: null,
    implementedAt: null,
    implementedBy: null,
    outcome: null,
    implementationNotes: null,
    closedAt: null,
    closedBy: null,
    closureNote: null,
    emergencyApprovalWindowHours: null,
    emergencyApprovalDueAt: null,
    emergencyApprovalStatus: "not_applicable",
    evidenceDocumentCount: 0,
    createdAt: "2026-12-05T09:00:00Z",
    updatedAt: "2026-12-05T09:00:00Z",
    ...overrides,
  };
}

interface WorkflowApiOptions {
  initialAccess: WorkspaceAccess;
  initialChanges?: ChangeRecord[];
  initialSettings?: ChangeSettings;
  failFirstApproveAsSelfApproval?: boolean;
  documentPages?: Record<string, { documents: EvidenceDocument[]; nextBefore: string | null }>;
  approverMemberIds?: string[];
  systems?: ChangeSystemChoice[];
}

/** Stateful mock backend covering all change-record lifecycle, CSV import, system, and document routes. */
async function installWorkflowApi(page: Page, options: WorkflowApiOptions) {
  let currentAccess = options.initialAccess;
  const changes = new Map<string, ChangeRecord>();
  const evidenceByChange = new Map<string, ChangeEvidenceDocument[]>();
  const historyByChange = new Map<string, ChangeHistoryEvent[]>();
  const importedDedupKeys = new Map<string, string>();
  let nextId = 200;
  let settings: ChangeSettings = options.initialSettings ?? {
    emergencyApprovalWindowHours: null,
    updatedAt: null,
    updatedBy: null,
  };
  let remainingSelfApprovalRefusals = options.failFirstApproveAsSelfApproval ? 1 : 0;

  const writes: Array<{ method: string; path: string; body: Record<string, unknown> }> = [];

  for (const record of options.initialChanges ?? []) {
    changes.set(record.id, { ...record });
    evidenceByChange.set(record.id, []);
    historyByChange.set(record.id, [
      {
        id: `${record.id}-h1`,
        action: "created",
        actor: record.requester,
        occurredAt: record.createdAt,
        fromState: null,
        toState: "draft",
        note: null,
      },
    ]);
  }

  function pushHistory(
    id: string,
    action: ChangeHistoryEvent["action"],
    fromState: ChangeRecord["state"] | null,
    toState: ChangeRecord["state"] | null,
    note: string | null,
    occurredAt: string,
  ) {
    const events = historyByChange.get(id) ?? [];
    events.unshift({
      id: `${id}-h${events.length + 1}`,
      action,
      actor: person(currentAccess.memberId, displayNameFor(currentAccess.memberId)),
      occurredAt,
      fromState,
      toState,
      note,
    });
    historyByChange.set(id, events);
  }

  function parseCsv(sourceName: string, csvText: string): CsvImportPreviewRow[] {
    const lines = csvText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    if (lines.length < 2) return [];
    const headers = lines[0]!.split(",").map((cell) => cell.trim().toLowerCase());
    const rows: CsvImportPreviewRow[] = [];
    const seenInFile = new Set<string>();
    for (let index = 1; index < lines.length; index += 1) {
      const cells = lines[index]!.split(",").map((cell) => cell.trim());
      const cell = (name: string) => {
        const idx = headers.indexOf(name);
        return idx >= 0 ? (cells[idx] ?? "") : "";
      };
      const title = cell("title");
      const category = cell("category");
      const changeType = cell("change_type");
      const externalRef = cell("external_ref") || null;
      const validTypes = ["standard", "normal", "emergency"];
      const validCategories = Object.keys(CHANGE_CATEGORY_LABELS);
      if (!title || !validCategories.includes(category) || !validTypes.includes(changeType)) {
        rows.push({
          rowNumber: index + 1,
          status: "invalid",
          title: title || null,
          category: validCategories.includes(category) ? (category as ChangeRecord["category"]) : null,
          changeType: validTypes.includes(changeType) ? (changeType as ChangeRecord["changeType"]) : null,
          externalRef,
          systemName: cell("system") || null,
          existingChangeId: null,
          error: !title
            ? "Missing title"
            : !validCategories.includes(category)
              ? "Unknown category"
              : "Invalid change_type",
        });
        continue;
      }
      const dedupKey = `${sourceName.trim().toLowerCase()}::${(externalRef ?? title).toLowerCase()}`;
      const existingChangeId = importedDedupKeys.get(dedupKey) ?? null;
      if (existingChangeId || seenInFile.has(dedupKey)) {
        rows.push({
          rowNumber: index + 1,
          status: "duplicate",
          title,
          category: category as ChangeRecord["category"],
          changeType: changeType as ChangeRecord["changeType"],
          externalRef,
          systemName: cell("system") || null,
          existingChangeId,
          error: null,
        });
        continue;
      }
      seenInFile.add(dedupKey);
      rows.push({
        rowNumber: index + 1,
        status: "new",
        title,
        category: category as ChangeRecord["category"],
        changeType: changeType as ChangeRecord["changeType"],
        externalRef,
        systemName: cell("system") || null,
        existingChangeId: null,
        error: null,
      });
    }
    return rows;
  }

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));

  await page.route(/\/api\/documents(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    const search = url.searchParams.get("search")?.trim().toLowerCase() ?? "";
    const before = url.searchParams.get("before") ?? "";
    if (options.documentPages && !search) {
      const paged = options.documentPages[before] ?? { documents: [], nextBefore: null };
      const allCount = Object.values(options.documentPages).reduce((sum, entry) => sum + entry.documents.length, 0);
      return route.fulfill({
        json: {
          access: currentAccess,
          limits: { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf", "image/png", "text/csv"] },
          documents: paged.documents,
          total: allCount,
          nextBefore: paged.nextBefore,
        },
      });
    }
    const matching = evidenceDocsFixture.filter((doc) => doc.title.toLowerCase().includes(search));
    return route.fulfill({
      json: {
        access: currentAccess,
        limits: { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf", "image/png", "text/csv"] },
        documents: matching,
        total: matching.length,
        nextBefore: null,
      },
    });
  });

  const activeSystems = options.systems ?? systemsFixture;
  await page.route(/\/api\/changes\/systems(?:\?|$)/, (route) => route.fulfill({
    json: { access: currentAccess, systems: activeSystems, nextAfter: null },
  }));

  await page.route(/\/api\/changes\/settings(?:\?|$)/, (route) => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      writes.push({ method: "PUT", path: "/api/changes/settings", body });
      const hours = Number(body.emergencyApprovalWindowHours);
      const dueMs = Date.now() + hours * 3_600_000;
      const dueYear = Number.isFinite(dueMs) ? new Date(dueMs).getUTCFullYear() : Number.NaN;
      if (
        !Number.isInteger(hours)
        || hours < 1
        || hours > 2_147_483_647
        || !Number.isFinite(dueYear)
        || dueYear < 1
        || dueYear > 9999
      ) {
        return route.fulfill({ status: 400, json: { error: "invalid_request" } });
      }
      settings = {
        emergencyApprovalWindowHours: hours,
        updatedAt: "2026-12-06T12:00:00Z",
        updatedBy: person(currentAccess.memberId, displayNameFor(currentAccess.memberId)),
      };
    }
    return route.fulfill({ json: { access: currentAccess, settings } });
  });

  await page.route("**/api/changes/imports/preview", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push({ method: "POST", path: "/api/changes/imports/preview", body });
    const sourceName = String(body.sourceName ?? "");
    const csvText = String(body.csvText ?? "");
    const rows = parseCsv(sourceName, csvText);
    const summary = {
      totalRows: rows.length,
      newCount: rows.filter((row) => row.status === "new").length,
      duplicateCount: rows.filter((row) => row.status === "duplicate").length,
      invalidCount: rows.filter((row) => row.status === "invalid").length,
    };
    return route.fulfill({ json: { access: currentAccess, sourceName, summary, rows } });
  });

  await page.route("**/api/changes/imports", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push({ method: "POST", path: "/api/changes/imports", body });
    const sourceName = String(body.sourceName ?? "");
    const csvText = String(body.csvText ?? "");
    const rows = parseCsv(sourceName, csvText);
    if (rows.some((row) => row.status === "invalid")) {
      return route.fulfill({ status: 400, json: { error: "csv_has_invalid_rows" } });
    }
    const createdChangeIds: string[] = [];
    let duplicateCount = 0;
    const importedAt = "2026-12-06T13:00:00Z";
    for (const row of rows) {
      if (row.status === "duplicate") {
        duplicateCount += 1;
        continue;
      }
      const id = String(nextId);
      nextId += 1;
      const dedupKey = `${sourceName.trim().toLowerCase()}::${(row.externalRef ?? row.title ?? "").toLowerCase()}`;
      importedDedupKeys.set(dedupKey, id);
      const created = makeChange({
        id,
        title: row.title ?? "Imported change",
        description: `Imported from ${sourceName}`,
        category: row.category ?? "cloud-console-and-iam",
        changeType: row.changeType ?? "normal",
        state: "draft",
        source: "csv_import",
        sourceName,
        importedAt,
        externalRef: row.externalRef,
        systemScopeEntryId: null,
        systemName: row.systemName,
        systemKind: row.systemName ? "system" : null,
        requesterMemberId: currentAccess.memberId,
        requester: person(currentAccess.memberId, displayNameFor(currentAccess.memberId)),
        createdAt: importedAt,
        updatedAt: importedAt,
      });
      changes.set(id, created);
      evidenceByChange.set(id, []);
      historyByChange.set(id, []);
      pushHistory(id, "imported", null, "draft", `Imported from ${sourceName}`, importedAt);
      createdChangeIds.push(id);
    }
    return route.fulfill({
      status: createdChangeIds.length > 0 ? 201 : 200,
      json: {
        access: currentAccess,
        importId: String(nextId),
        sourceName,
        importedAt,
        totalRows: rows.length,
        createdCount: createdChangeIds.length,
        duplicateCount,
        createdChangeIds,
      },
    });
  });

  await page.route(/\/api\/changes\/(\d+)\/(submit|return-to-draft|approve|reject|implement|close)$/, (route) => {
    const match = /\/api\/changes\/(\d+)\/(submit|return-to-draft|approve|reject|implement|close)$/.exec(route.request().url());
    const id = match![1]!;
    const action = match![2]!;
    const existing = changes.get(id);
    if (!existing) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const body = (route.request().postDataJSON() ?? {}) as Record<string, unknown>;
    writes.push({ method: "POST", path: `/api/changes/${id}/${action}`, body });
    const actor = person(currentAccess.memberId, displayNameFor(currentAccess.memberId));

    if (action === "submit") {
      const nextState = existing.changeType === "standard" ? "approved" : "awaiting_approval";
      const updated: ChangeRecord = {
        ...existing,
        state: nextState,
        submittedAt: "2026-12-06T10:00:00Z",
        submittedBy: actor,
        updatedAt: "2026-12-06T10:00:00Z",
      };
      changes.set(id, updated);
      pushHistory(id, "submitted", existing.state, nextState, null, updated.updatedAt);
      return route.fulfill({ json: { access: currentAccess, change: updated } });
    }

    if (action === "return-to-draft") {
      if (existing.state !== "awaiting_approval") {
        return route.fulfill({ status: 409, json: { error: "invalid_state_transition" } });
      }
      const note = typeof body.note === "string" ? body.note : null;
      const updated: ChangeRecord = {
        ...existing,
        state: "draft",
        submittedAt: null,
        submittedBy: null,
        updatedAt: "2026-12-06T10:15:00Z",
      };
      changes.set(id, updated);
      pushHistory(id, "returned_to_draft", existing.state, "draft", note, updated.updatedAt);
      return route.fulfill({ json: { access: currentAccess, change: updated } });
    }

    if (action === "approve") {
      if (remainingSelfApprovalRefusals > 0 || existing.requesterMemberId === currentAccess.memberId) {
        remainingSelfApprovalRefusals = Math.max(0, remainingSelfApprovalRefusals - 1);
        return route.fulfill({ status: 403, json: { error: "self_approval_not_allowed" } });
      }
      const isEmergencyPostHoc = existing.changeType === "emergency" && existing.implementedAt !== null;
      const nextState = isEmergencyPostHoc ? "implemented" : "approved";
      const updated: ChangeRecord = {
        ...existing,
        state: nextState,
        approvedAt: "2026-12-06T11:30:00Z",
        approvedBy: actor,
        approvalNote: typeof body.note === "string" ? body.note : null,
        emergencyApprovalStatus: isEmergencyPostHoc
          ? (existing.emergencyApprovalDueAt ? "approved_on_time" : "approved")
          : existing.emergencyApprovalStatus,
        updatedAt: "2026-12-06T11:30:00Z",
      };
      changes.set(id, updated);
      pushHistory(id, "approved", existing.state, nextState, updated.approvalNote, updated.updatedAt);
      return route.fulfill({ json: { access: currentAccess, change: updated } });
    }

    if (action === "reject") {
      if (
        existing.changeType === "emergency"
        && existing.state === "implemented"
        && existing.requesterMemberId === currentAccess.memberId
      ) {
        return route.fulfill({ status: 403, json: { error: "self_rejection_not_allowed" } });
      }
      const reason = String(body.reason ?? "").trim();
      if (!reason) return route.fulfill({ status: 400, json: { error: "reason_required" } });
      const updated: ChangeRecord = {
        ...existing,
        state: "rejected",
        rejectedAt: "2026-12-06T11:45:00Z",
        rejectedBy: actor,
        rejectionReason: reason,
        emergencyApprovalStatus: existing.changeType === "emergency" ? "rejected" : existing.emergencyApprovalStatus,
        updatedAt: "2026-12-06T11:45:00Z",
      };
      changes.set(id, updated);
      pushHistory(id, "rejected", existing.state, "rejected", reason, updated.updatedAt);
      return route.fulfill({ json: { access: currentAccess, change: updated } });
    }

    if (action === "implement") {
      const actualAt = String(body.actualAt ?? "2026-12-06T12:15:00Z");
      const outcome = String(body.outcome ?? "successful") as ChangeRecord["outcome"];
      const notes = typeof body.notes === "string" ? body.notes : null;
      const docIds = Array.isArray(body.evidenceDocumentIds) ? body.evidenceDocumentIds.map(String) : [];
      const allKnownDocs = options.documentPages
        ? Object.values(options.documentPages).flatMap((entry) => entry.documents)
        : evidenceDocsFixture;
      const linked: ChangeEvidenceDocument[] = docIds
        .map((docId) => allKnownDocs.find((doc) => doc.id === docId))
        .filter((doc): doc is EvidenceDocument => doc !== undefined)
        .map((doc) => ({
          documentId: doc.id,
          title: doc.title,
          classification: doc.classification,
          fileName: doc.currentVersion?.fileName ?? null,
          version: doc.versionCount,
          digest: doc.currentVersion?.digest ?? null,
          linkedAt: "2026-12-06T12:20:00Z",
          linkedBy: actor,
        }));
      evidenceByChange.set(id, linked);
      const unapprovedNormal = existing.changeType === "normal" && existing.state !== "approved";
      const nextState = unapprovedNormal ? "implemented_without_approval" : "implemented";
      const isUnapprovedEmergency = existing.changeType === "emergency" && existing.approvedAt === null;
      const dueAt = isUnapprovedEmergency
        ? (settings.emergencyApprovalWindowHours !== null
          ? new Date(Date.parse(actualAt) + settings.emergencyApprovalWindowHours * 3_600_000).toISOString()
          : null)
        : existing.emergencyApprovalDueAt;
      const updated: ChangeRecord = {
        ...existing,
        state: nextState,
        implementedWithoutApproval: unapprovedNormal,
        actualAt,
        implementedAt: "2026-12-06T12:20:00Z",
        implementedBy: actor,
        outcome,
        implementationNotes: notes,
        evidenceDocumentCount: linked.length,
        emergencyApprovalWindowHours: isUnapprovedEmergency
          ? settings.emergencyApprovalWindowHours
          : existing.emergencyApprovalWindowHours,
        emergencyApprovalDueAt: dueAt,
        emergencyApprovalStatus: isUnapprovedEmergency ? "pending" : existing.emergencyApprovalStatus,
        updatedAt: "2026-12-06T12:20:00Z",
      };
      changes.set(id, updated);
      pushHistory(
        id,
        unapprovedNormal ? "implemented_without_approval" : "implemented",
        existing.state,
        nextState,
        notes,
        updated.updatedAt,
      );
      return route.fulfill({ json: { access: currentAccess, change: updated, evidenceDocuments: linked } });
    }

    const closeNote = typeof body.note === "string" ? body.note : null;
    const isUnapprovedEmergency = existing.changeType === "emergency" && existing.approvedAt === null;
    const hasOtherApprover = options.approverMemberIds
      ? options.approverMemberIds.some((memberId) => memberId !== existing.requesterMemberId)
      : true;
    if (isUnapprovedEmergency && hasOtherApprover) {
      return route.fulfill({ status: 409, json: { error: "emergency_approval_required" } });
    }
    const updated: ChangeRecord = {
      ...existing,
      state: "closed",
      implementedWithoutApproval: existing.implementedWithoutApproval || isUnapprovedEmergency,
      emergencyApprovalStatus: isUnapprovedEmergency ? "not_applicable" : existing.emergencyApprovalStatus,
      closedAt: "2026-12-06T14:00:00Z",
      closedBy: actor,
      closureNote: closeNote,
      updatedAt: "2026-12-06T14:00:00Z",
    };
    changes.set(id, updated);
    const historyNote = isUnapprovedEmergency
      ? [
        "Follow-up approval waived: no other active approver existed in the workspace at close time.",
        closeNote,
      ].filter(Boolean).join("\n\n")
      : closeNote;
    pushHistory(
      id,
      isUnapprovedEmergency ? "closed_without_approval" : "closed",
      existing.state,
      "closed",
      historyNote,
      updated.updatedAt,
    );
    return route.fulfill({ json: { access: currentAccess, change: updated } });
  });

  if (options.approverMemberIds) {
    const approverIds = options.approverMemberIds;
    await page.route(/\/api\/workspace\/members(?:\?|$)/, (route) => route.fulfill({
      json: {
        access: currentAccess,
        memberIds: approverIds,
        members: approverIds.map((memberId) => ({ memberId, displayName: displayNameFor(memberId) })),
        nextAfter: null,
      },
    }));
  }

  await page.route(/\/api\/changes\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/changes\/(\d+)/.exec(route.request().url())![1]!;
    const existing = changes.get(id);
    if (!existing) return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      writes.push({ method: "PUT", path: `/api/changes/${id}`, body });
      if (existing.state !== "draft") {
        return route.fulfill({ status: 409, json: { error: "invalid_state_transition" } });
      }
      if (existing.changeType === "emergency" && body.changeType !== "emergency") {
        return route.fulfill({ status: 409, json: { error: "emergency_type_permanent" } });
      }
      const systemId = typeof body.systemScopeEntryId === "string" ? body.systemScopeEntryId : null;
      const sys = activeSystems.find((entry) => entry.id === systemId) ?? null;
      const updated: ChangeRecord = {
        ...existing,
        title: String(body.title ?? existing.title),
        description: String(body.description ?? existing.description),
        systemScopeEntryId: systemId,
        systemName: sys?.name ?? null,
        systemKind: sys?.kind ?? null,
        category: String(body.category ?? existing.category) as ChangeRecord["category"],
        plannedAt: typeof body.plannedAt === "string" ? body.plannedAt : null,
        riskImpactNote: typeof body.riskImpactNote === "string" ? body.riskImpactNote : "",
        testingNote: typeof body.testingNote === "string" ? body.testingNote : "",
        rollbackPlan: typeof body.rollbackPlan === "string" ? body.rollbackPlan : "",
        linkedTicketRef: typeof body.linkedTicketRef === "string" ? body.linkedTicketRef : null,
        checklist: Array.isArray(body.checklist) ? body.checklist.map(Boolean) : existing.checklist,
        updatedAt: "2026-12-06T09:30:00Z",
      };
      changes.set(id, updated);
      return route.fulfill({ json: { access: currentAccess, change: updated } });
    }
    return route.fulfill({
      json: {
        access: currentAccess,
        change: existing,
        evidenceDocuments: evidenceByChange.get(id) ?? [],
        history: historyByChange.get(id) ?? [],
        nextHistoryBefore: null,
      },
    });
  });

  await page.route(/\/api\/changes(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      writes.push({ method: "POST", path: "/api/changes", body });
      const id = String(nextId);
      nextId += 1;
      const systemId = typeof body.systemScopeEntryId === "string" ? body.systemScopeEntryId : null;
      const sys = activeSystems.find((entry) => entry.id === systemId) ?? null;
      const changeType = String(body.changeType ?? "normal") as ChangeRecord["changeType"];
      const submitNow = body.submit === true;
      const state: ChangeRecord["state"] = submitNow
        ? (changeType === "standard" ? "approved" : "awaiting_approval")
        : "draft";
      const actor = person(currentAccess.memberId, displayNameFor(currentAccess.memberId));
      const created = makeChange({
        id,
        title: String(body.title ?? ""),
        description: String(body.description ?? ""),
        systemScopeEntryId: systemId,
        systemName: sys?.name ?? null,
        systemKind: sys?.kind ?? null,
        category: String(body.category ?? "cloud-console-and-iam") as ChangeRecord["category"],
        changeType,
        state,
        requesterMemberId: currentAccess.memberId,
        requester: actor,
        plannedAt: typeof body.plannedAt === "string" ? body.plannedAt : null,
        riskImpactNote: typeof body.riskImpactNote === "string" ? body.riskImpactNote : "",
        testingNote: typeof body.testingNote === "string" ? body.testingNote : "",
        rollbackPlan: typeof body.rollbackPlan === "string" ? body.rollbackPlan : "",
        linkedTicketRef: typeof body.linkedTicketRef === "string" ? body.linkedTicketRef : null,
        checklist: Array.isArray(body.checklist) ? body.checklist.map(Boolean) : emptyChecklist(),
        submittedAt: submitNow ? "2026-12-06T09:15:00Z" : null,
        submittedBy: submitNow ? actor : null,
        createdAt: "2026-12-06T09:15:00Z",
        updatedAt: "2026-12-06T09:15:00Z",
      });
      changes.set(id, created);
      evidenceByChange.set(id, []);
      historyByChange.set(id, []);
      pushHistory(id, "created", null, "draft", null, created.createdAt);
      if (submitNow) {
        pushHistory(id, "submitted", "draft", state, null, created.createdAt);
      }
      return route.fulfill({ status: 201, json: { access: currentAccess, change: created } });
    }
    const list = [...changes.values()].sort((a, b) => Number(b.id) - Number(a.id));
    return route.fulfill({
      json: {
        access: currentAccess,
        changes: list,
        total: list.length,
        nextAfter: null,
        settings,
      },
    });
  });

  return {
    writes,
    changes,
    setAccess(next: WorkspaceAccess) {
      currentAccess = next;
    },
  };
}

test("full normal change workflow: request, submit, refuse self-approval, independently approve, implement with linked evidence, and close", async ({ page }) => {
  const api = await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    failFirstApproveAsSelfApproval: true,
  });

  await page.goto("/changes");
  await expect(page.getByRole("heading", { name: "Changes", exact: true, level: 1 })).toBeVisible();

  // Guard ChangeRecordFormDrawer isDirty: untouched closes on Escape; typed Title prompts before discarding.
  const openCreateDrawer = async () => {
    await page.getByRole("button", { name: "New change", exact: true }).first().click();
    const drawer = page.getByRole("dialog", { name: "New change record" });
    await expect(drawer).toBeVisible();
    await expect(drawer.getByRole("textbox", { name: /^Title/ })).toBeFocused();
    return drawer;
  };
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  let createDrawer = await openCreateDrawer();
  await page.keyboard.press("Escape");
  await expect(createDrawer).toBeHidden();
  await expect(discard).toHaveCount(0);

  createDrawer = await openCreateDrawer();
  await createDrawer.getByRole("textbox", { name: /^Title/ }).fill("Unsaved DNS change");
  await page.keyboard.press("Escape");
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing" }).click();
  await expect(discard).toBeHidden();
  await expect(createDrawer.getByRole("textbox", { name: /^Title/ })).toHaveValue("Unsaved DNS change");
  await page.keyboard.press("Escape");
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(createDrawer).toBeHidden();
  expect(api.writes).toHaveLength(0);

  // Create draft change through FormDrawer and verify blur/submit validation moves focus to Title.
  createDrawer = await openCreateDrawer();
  const titleInput = createDrawer.getByRole("textbox", { name: /^Title/ });
  await expect(titleInput).toHaveValue("");

  await createDrawer.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(titleInput).toHaveAttribute("aria-invalid", "true");
  await expect(titleInput).toBeFocused();
  expect(api.writes).toHaveLength(0);

  await titleInput.fill("Rotate production TLS certificate");
  await createDrawer.getByRole("textbox", { name: /^Description/ }).fill("Renew wildcard TLS certificate in edge CDN.");
  await createDrawer.getByRole("combobox", { name: /^System/ }).click();
  await page.getByRole("option", { name: /Production AWS Account/ }).click();
  await createDrawer.getByRole("combobox", { name: /^Category/ }).click();
  await page.getByRole("option", { name: new RegExp(CHANGE_CATEGORY_LABELS["dns-tls-and-email-auth"]) }).click();
  await createDrawer.getByLabel(/^Planned date \(UTC\)/).fill("2026-12-12");
  await createDrawer.getByRole("textbox", { name: /^Planned time \(UTC\)/ }).fill("15:30");
  await createDrawer.getByRole("textbox", { name: /^Risk and impact note/ }).fill("Zero downtime during cert swap.");
  await createDrawer.getByRole("textbox", { name: /^Testing note/ }).fill("Verified chain on staging edge.");
  await createDrawer.getByRole("textbox", { name: /^Rollback plan/ }).fill("Re-enable previous cert binding.");
  await createDrawer.getByRole("textbox", { name: /^Linked ticket reference/ }).fill("OPS-882");
  // Steps 1 to 3 derive from filled fields automatically, so no manual draft checkboxes appear.
  await expect(createDrawer.getByRole("checkbox")).toHaveCount(0);

  await createDrawer.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(createDrawer).toBeHidden();
  await expect(notifications(page).getByText(/Rotate production TLS certificate/)).toBeVisible();
  await dismissToasts(page);

  const createWrite = api.writes.find((entry) => entry.method === "POST" && entry.path === "/api/changes");
  expect(createWrite?.body).toMatchObject({
    title: "Rotate production TLS certificate",
    systemScopeEntryId: "10",
    category: "dns-tls-and-email-auth",
    changeType: "normal",
    plannedAt: "2026-12-12T15:30:00Z",
    linkedTicketRef: "OPS-882",
    submit: false,
  });

  // Submit draft for approval from peek -> confirmation Dialog.
  const peek = page.getByRole("dialog", { name: "Rotate production TLS certificate" });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "Submit for approval", exact: true }).click();
  const submitDialog = page.getByRole("dialog", { name: "Submit change for approval?" });
  await expect(submitDialog).toBeVisible();
  await submitDialog.getByRole("button", { name: "Submit for approval", exact: true }).click();
  await expect(submitDialog).toBeHidden();

  // Requester Priya Shah cannot approve her own change.
  await expect(peek.getByText("Awaiting approval")).toBeVisible();
  await expect(peek.getByRole("button", { name: "Approve change" })).toHaveCount(0);

  // Switch to independent operator Alex Kim and open the full record page.
  api.setAccess(operatorAlex);
  await page.goto("/changes/200");
  await expect(page.getByRole("heading", { name: "Rotate production TLS certificate", level: 1 })).toBeVisible();
  // Non-author operator does not see the self-approval notice; steps 1–2 are complete and steps 4–6 are pending.
  await expect(
    page.getByRole("status").filter({ has: page.getByRole("button", { name: "Return to draft", exact: true }) }),
  ).toHaveCount(0);
  const checklistList = page.getByRole("list", { name: "Approval and rollback checklist" });
  await expect(checklistList.getByRole("listitem")).toHaveCount(6);
  await expect(checklistList.getByRole("listitem").nth(0).getByText("Completed", { exact: true })).toBeVisible();
  await expect(checklistList.getByRole("listitem").nth(1).getByText("Completed", { exact: true })).toBeVisible();
  await expect(checklistList.getByRole("listitem").nth(2).getByText("Completed", { exact: true })).toBeVisible();
  await expect(checklistList.getByRole("listitem").nth(3).getByText("Not completed", { exact: true })).toBeVisible();
  await expect(checklistList.getByRole("listitem").nth(4).getByText("Not completed", { exact: true })).toBeVisible();
  await expect(checklistList.getByRole("listitem").nth(5).getByText("Not completed", { exact: true })).toBeVisible();

  // First approval attempt hits mocked server `self_approval_not_allowed` refusal -> Banner in dialog, session stays intact.
  await page.getByRole("button", { name: "Approve change", exact: true }).click();
  const approveDialog = page.getByRole("dialog", { name: "Approve change" });
  await expect(approveDialog).toBeVisible();
  await approveDialog.getByRole("textbox", { name: /^Approval note/ }).fill("Reviewed staging verification and rollback.");
  await approveDialog.getByRole("button", { name: "Approve change", exact: true }).click();
  await expect(approveDialog.getByRole("alert").filter({ hasText: /cannot approve their own change/i })).toBeVisible();

  // Second attempt succeeds as independent approver Alex Kim and completes step 4 automatically.
  await approveDialog.getByRole("button", { name: "Approve change", exact: true }).click();
  await expect(approveDialog).toBeHidden();
  await expect(page.getByText("Approved", { exact: true }).first()).toBeVisible();
  await expect(checklistList.getByRole("listitem").nth(3).getByText("Completed", { exact: true })).toBeVisible();
  await expect(checklistList.getByRole("listitem").nth(4).getByText("Not completed", { exact: true })).toBeVisible();

  // Record implementation with linked Evidence document from IAN-60 API.
  await page.getByRole("button", { name: "Record implementation", exact: true }).click();
  const implDrawer = page.getByRole("dialog", { name: "Record implementation" });
  await expect(implDrawer).toBeVisible();
  // Approved normal change must NOT show the unapproved-implementation warning banner.
  await expect(implDrawer.getByRole("alert").filter({ hasText: /Implemented without approval/i })).toHaveCount(0);
  await implDrawer.getByLabel(/^Actual date \(UTC\)/).fill("2026-12-12");
  await implDrawer.getByRole("textbox", { name: /^Actual time \(UTC\)/ }).fill("15:45");
  // It opens with no outcome picked, and recording without one sends nothing.
  await expect(implDrawer.getByRole("radio", { checked: true })).toHaveCount(0);
  await implDrawer.getByRole("button", { name: "Record implementation", exact: true }).click();
  await expectGroupUnanswered(implDrawer.getByRole("radiogroup", { name: /^Outcome/ }));
  expect(api.writes.filter((entry) => entry.path === "/api/changes/200/implement")).toHaveLength(0);
  await implDrawer.getByRole("radio", { name: /^Successful/ }).check();
  await implDrawer.getByRole("textbox", { name: /^Implementation notes/ }).fill("Cert rotated cleanly; TLS chain verified.");
  await implDrawer.getByRole("checkbox", { name: /DNS zone verification screenshot/ }).check();
  await expect(implDrawer.getByRole("list", { name: "Selected evidence documents" }).getByText("DNS zone verification screenshot")).toBeVisible();

  await implDrawer.getByRole("button", { name: "Record implementation", exact: true }).click();
  await expect(implDrawer).toBeHidden();
  // Implementation automatically completes step 5 while step 6 stays pending.
  await expect(checklistList.getByRole("listitem").nth(4).getByText("Completed", { exact: true })).toBeVisible();
  await expect(checklistList.getByRole("listitem").nth(5).getByText("Not completed", { exact: true })).toBeVisible();

  const implWrite = api.writes.find((entry) => entry.path === "/api/changes/200/implement");
  expect(implWrite?.body).toMatchObject({
    actualAt: "2026-12-12T15:45:00Z",
    outcome: "successful",
    evidenceDocumentIds: ["502"],
  });

  // Verify linked evidence appears on the Implementation tab.
  await page.getByRole("tab", { name: /Implementation/ }).click();
  await expect(page.getByRole("table", { name: "Linked evidence documents" }).getByText("DNS zone verification screenshot")).toBeVisible();

  // Close the change via CloseChangeDialog and verify step 6 automatically completes.
  await page.getByRole("button", { name: "Close change", exact: true }).click();
  const closeDialog = page.getByRole("dialog", { name: "Close change" });
  await expect(closeDialog).toBeVisible();
  await closeDialog.getByRole("textbox", { name: /^Closure note/ }).fill("Post-change checks confirmed.");
  await closeDialog.getByRole("button", { name: "Close change", exact: true }).click();
  await expect(closeDialog).toBeHidden();
  await expect(page.getByText("Closed", { exact: true }).first()).toBeVisible();
  await page.getByRole("tab", { name: /Overview/ }).click();
  await expect(checklistList.getByRole("listitem").nth(5).getByText("Completed", { exact: true })).toBeVisible();
});

test("normal change implemented before approval warns and lands in Implemented without approval state", async ({ page }) => {
  const unapprovedNormal = makeChange({
    id: "102",
    title: "Update SaaS retention setting",
    category: "saas-security-configuration",
    changeType: "normal",
    state: "awaiting_approval",
    requesterMemberId: "priya-shah",
    requester: person("priya-shah", "Priya Shah"),
  });
  await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    initialChanges: [unapprovedNormal],
  });

  await page.goto("/changes/102");
  await expect(page.getByRole("heading", { name: "Update SaaS retention setting", level: 1 })).toBeVisible();

  await page.getByRole("button", { name: "More actions for Update SaaS retention setting" }).click();
  await page.getByRole("menuitem", { name: "Record implementation" }).click();

  const implDrawer = page.getByRole("dialog", { name: "Record implementation" });
  await expect(implDrawer).toBeVisible();
  // Acceptance 1 warning banner before recording implementation on an unapproved normal change.
  await expect(implDrawer.getByRole("alert").filter({ hasText: /Implemented without approval/i })).toBeVisible();

  await implDrawer.getByLabel(/^Actual date \(UTC\)/).fill("2026-12-06");
  await implDrawer.getByRole("textbox", { name: /^Actual time \(UTC\)/ }).fill("11:00");
  await implDrawer.getByRole("radio", { name: /^Successful/ }).check();
  await implDrawer.getByRole("button", { name: "Record implementation", exact: true }).click();
  await expect(implDrawer).toBeHidden();

  await expect(page.getByText("Implemented without approval", { exact: true }).first()).toBeVisible();
});

test("emergency change handles unset review window without due time, accepts >720h window configuration, and stays permanently emergency across post-hoc approval", async ({ page }) => {
  const emergencyChange = makeChange({
    id: "103",
    title: "Block compromised egress IP",
    category: "cloud-console-and-iam",
    changeType: "emergency",
    state: "draft",
    requesterMemberId: "priya-shah",
    requester: person("priya-shah", "Priya Shah"),
  });
  const api = await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    initialChanges: [emergencyChange],
    initialSettings: { emergencyApprovalWindowHours: null, updatedAt: null, updatedBy: null },
  });

  // 1. Implement emergency change while no emergency window is configured -> waits for review with no due time.
  await page.goto("/changes/103");
  await page.getByRole("button", { name: "Edit details", exact: true }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit change record" });
  await expect(editDrawer).toBeVisible();
  await expect(editDrawer.getByRole("radio", { name: /^Normal/ })).toBeDisabled();
  await expect(editDrawer.getByRole("radio", { name: /^Emergency/ })).toBeChecked();
  await editDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(editDrawer).toBeHidden();

  await page.getByRole("button", { name: "Record implementation", exact: true }).click();
  const implDrawer = page.getByRole("dialog", { name: "Record implementation" });
  await implDrawer.getByLabel(/^Actual date \(UTC\)/).fill("2026-12-06");
  await implDrawer.getByRole("textbox", { name: /^Actual time \(UTC\)/ }).fill("10:00");
  await implDrawer.getByRole("radio", { name: /^Successful/ }).check();
  await implDrawer.getByRole("button", { name: "Record implementation", exact: true }).click();
  await expect(implDrawer).toBeHidden();

  await expect(page.getByText(/Waiting for review/).first()).toBeVisible();
  await expect(page.getByText(/no due time/i).first()).toBeVisible();

  // 2. Configure workspace emergency window above 720 hours (840h) from unset state.
  await page.goto("/changes");
  await page.getByRole("button", { name: "More change register actions" }).click();
  await expect(page.getByRole("menuitem", { name: /Emergency approval window.*Not set/ })).toBeVisible();
  await page.getByRole("menuitem", { name: /^Emergency approval window/ }).click();
  const settingDialog = page.getByRole("dialog", { name: "Emergency approval window" });
  await expect(settingDialog).toBeVisible();
  await expect(settingDialog.getByText("Not set", { exact: true })).toBeVisible();

  const hoursInput = settingDialog.getByRole("textbox", { name: /^Approval window \(hours\)/ });
  const saveButton = settingDialog.getByRole("button", { name: "Save window", exact: true });
  await expect(hoursInput).toHaveValue("");
  await expect(saveButton).toBeDisabled();
  await hoursInput.fill("0");
  await hoursInput.blur();
  await expect(saveButton).toBeDisabled();
  await expect(hoursInput).toHaveAttribute("aria-invalid", "true");
  const invalidHoursAlert = settingDialog.getByRole("alert").filter({ hasText: /\S/ });
  await expect(invalidHoursAlert).toBeVisible();
  const invalidHoursMessage = (await invalidHoursAlert.innerText()).trim();
  expect(invalidHoursMessage.length).toBeGreaterThan(0);

  // Enter i32::MAX: no client-side cap blocks submitting to the API; 400 surfaces the same invalid-hours feedback.
  await hoursInput.fill("2147483647");
  await expect(saveButton).toBeEnabled();
  await saveButton.click();
  await expect(settingDialog).toBeVisible();
  await expect(hoursInput).toHaveAttribute("aria-invalid", "true");
  await expect(hoursInput).toBeFocused();
  await expect(invalidHoursAlert).toBeVisible();
  expect((await invalidHoursAlert.innerText()).trim()).toBe(invalidHoursMessage);
  expect(api.writes.some((entry) => entry.path === "/api/changes/settings" && entry.body.emergencyApprovalWindowHours === 2147483647)).toBe(true);

  await hoursInput.fill("840");
  await expect(saveButton).toBeEnabled();
  await saveButton.click();
  await expect(settingDialog).toBeHidden();
  expect(api.writes.some((entry) => entry.path === "/api/changes/settings" && entry.body.emergencyApprovalWindowHours === 840)).toBe(true);

  // 3. Independent operator Alex Kim approves post-hoc (implemented without a deadline -> displays "Approved", not "Approved within window").
  api.setAccess(operatorAlex);
  await page.goto("/changes/103?tab=implementation");
  await page.getByRole("button", { name: "Approve emergency change", exact: true }).click();
  const approveDialog = page.getByRole("dialog", { name: "Approve emergency change" });
  await expect(approveDialog).toBeVisible();
  await expect(approveDialog.getByText("No due time set", { exact: true })).toBeVisible();
  await approveDialog.getByRole("textbox", { name: /^Approval note/ }).fill("Verified containment action and IaC follow-up.");
  await approveDialog.getByRole("button", { name: "Approve emergency change", exact: true }).click();
  await expect(approveDialog).toBeHidden();

  // Acceptance 3: permanently marked Emergency with both implementation and approval times present, without claiming "within window".
  await expect(page.getByText(/Emergency/).first()).toBeVisible();
  await expect(page.locator('time[datetime="2026-12-06T12:20:00Z"]')).toBeVisible();
  await expect(page.locator('time[datetime="2026-12-06T11:30:00Z"]')).toBeVisible();
  await expect(page.getByText("Approved within window", { exact: true })).toHaveCount(0);
});

test("CSV import previews invalid/new/duplicate rows, imports records, and re-importing the same CSV creates zero duplicates", async ({ page }) => {
  const api = await installWorkflowApi(page, { initialAccess: operatorPriya });

  const invalidCsv = [
    "title,category,change_type,external_ref",
    "Update Okta MFA rule,idp-and-sso-policies,normal,JIRA-101",
    ",bad-category,normal,JIRA-102",
  ].join("\n");

  const validCsv = [
    "title,category,change_type,external_ref",
    "Update Okta MFA rule,idp-and-sso-policies,normal,JIRA-101",
    "Add firewall egress allowlist,cloud-console-and-iam,standard,JIRA-102",
  ].join("\n");

  await page.goto("/changes");
  await page.getByRole("button", { name: "Import CSV", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Import changes from CSV" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /^Source name/ })).not.toHaveAttribute("aria-invalid", "true");

  await drawer.getByRole("textbox", { name: /^Source name/ }).fill("Jira");
  await drawer.getByRole("radio", { name: "Paste CSV text" }).click();
  await drawer.getByRole("textbox", { name: /^CSV content/ }).fill(invalidCsv);
  await drawer.getByRole("button", { name: "Preview import", exact: true }).click();

  // Invalid row blocks Import changes and shows row-level status in preview table.
  const previewTable = drawer.getByRole("table", { name: "CSV import preview" });
  await expect(previewTable).toBeVisible();
  await expect(previewTable.getByText("Invalid", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Import changes", exact: true })).toBeDisabled();

  // Going Back keeps Source name and CSV text intact.
  await drawer.getByRole("button", { name: "Back", exact: true }).click();
  await expect(drawer.getByRole("textbox", { name: /^Source name/ })).toHaveValue("Jira");
  await drawer.getByRole("textbox", { name: /^CSV content/ }).fill(validCsv);
  await drawer.getByRole("button", { name: "Preview import", exact: true }).click();

  await expect(previewTable.getByText("New", { exact: true })).toHaveCount(2);
  await drawer.getByRole("button", { name: "Import changes", exact: true }).click();
  await expect(drawer).toBeHidden();
  await expect(notifications(page).getByText(/2 changes imported/i)).toBeVisible();

  const registerTable = page.getByRole("table", { name: "Change records" });
  await expect(registerTable.getByRole("link", { name: "Update Okta MFA rule" })).toBeVisible();
  await expect(registerTable.getByRole("link", { name: "Add firewall egress allowlist" })).toBeVisible();
  expect(api.changes.size).toBe(2);

  // Re-import the exact same CSV via file upload -> all rows preview as Duplicate and zero new records are created.
  await page.getByRole("button", { name: "Import CSV", exact: true }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("textbox", { name: /^Source name/ }).fill("Jira");
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "jira-changes.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(validCsv, "utf8"),
  });
  await drawer.getByRole("button", { name: "Preview import", exact: true }).click();

  await expect(previewTable.getByText("Duplicate", { exact: true })).toHaveCount(2);
  await expect(drawer.getByText("All rows have already been imported", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Import changes", exact: true })).toBeDisabled();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(api.changes.size).toBe(2);
});

test("Back waits while a refused CSV import holds the drawer, and the preview and recovery banner stay", async ({ page }) => {
  await installWorkflowApi(page, { initialAccess: operatorPriya });
  await page.route("**/api/changes/imports", (route) => route.fulfill({ status: 403, json: { error: "forbidden" } }));

  await page.goto("/changes");
  await page.getByRole("button", { name: "Import CSV", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Import changes from CSV" });
  await drawer.getByRole("textbox", { name: /^Source name/ }).fill("Jira");
  await drawer.getByRole("radio", { name: "Paste CSV text" }).click();
  await drawer.getByRole("textbox", { name: /^CSV content/ }).fill([
    "title,category,change_type,external_ref",
    "Update Okta MFA rule,idp-and-sso-policies,normal,JIRA-101",
  ].join("\n"));
  await drawer.getByRole("button", { name: "Preview import", exact: true }).click();
  await drawer.getByRole("button", { name: "Import changes", exact: true }).click();
  const banner = drawer.locator("form").locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });
  await expect(banner).toBeVisible();

  // Leaving the preview would settle the refusal and close the drawer, so Back says it is unavailable instead.
  await expectBlockedWithDescribedReason(drawer.getByRole("button", { name: "Back", exact: true }));
  await expect(drawer.getByRole("button", { name: "Import changes", exact: true })).toBeEnabled();
  await expect(banner).toBeVisible();
});

test("participant can request and submit a change without approval rights, and approver rejects with required reason", async ({ page }) => {
  const api = await installWorkflowApi(page, { initialAccess: participantSam });

  await page.goto("/changes");
  await expect(page.getByRole("button", { name: "New change", exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Import CSV" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More change register actions" })).toHaveCount(0);

  await page.getByRole("button", { name: "New change", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "New change record" });
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Enable SPF softfail on marketing domain");
  await drawer.getByRole("textbox", { name: /^Description/ }).fill("Update TXT record for marketing subdomain.");
  await drawer.getByRole("combobox", { name: /^Category/ }).click();
  await page.getByRole("option", { name: new RegExp(CHANGE_CATEGORY_LABELS["dns-tls-and-email-auth"]) }).click();
  await drawer.getByRole("button", { name: "Save & submit", exact: true }).click();
  await expect(drawer).toBeHidden();

  const created = api.writes.find((entry) => entry.method === "POST" && entry.path === "/api/changes");
  expect(created?.body).toMatchObject({
    title: "Enable SPF softfail on marketing domain",
    submit: true,
  });

  // Participant cannot approve, reject, or implement the change on its record page.
  await page.goto("/changes/200");
  await expect(page.getByRole("heading", { name: "Enable SPF softfail on marketing domain", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve change" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record implementation" })).toHaveCount(0);

  // Switch to operator approver Alex Kim and reject with required reason.
  api.setAccess(operatorAlex);
  await page.goto("/changes/200");
  await page.getByRole("button", { name: "More actions for Enable SPF softfail on marketing domain" }).click();
  await page.getByRole("menuitem", { name: "Reject change" }).click();

  const rejectDialog = page.getByRole("dialog", { name: "Reject change" });
  await expect(rejectDialog).toBeVisible();
  const reasonBox = rejectDialog.getByRole("textbox", { name: /^Rejection reason/ });
  await rejectDialog.getByRole("button", { name: "Reject change", exact: true }).click();
  await expect(reasonBox).toHaveAttribute("aria-invalid", "true");
  await expect(reasonBox).toBeFocused();

  await reasonBox.fill("Rollback steps for DNS TTL propagation are missing.");
  await rejectDialog.getByRole("button", { name: "Reject change", exact: true }).click();
  await expect(rejectDialog).toBeHidden();
  await expect(page.getByText("Rejected", { exact: true }).first()).toBeVisible();
});

test("shows a top self-approval notice with Return to draft, unlocks editing, and preserves both submission and return in history", async ({ page }) => {
  const api = await installWorkflowApi(page, { initialAccess: operatorPriya });

  await page.goto("/changes");
  await page.getByRole("button", { name: "New change", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "New change record" });
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Update production KMS key policy");
  await drawer.getByRole("textbox", { name: /^Description/ }).fill("Remove unused IAM principal from key policy.");
  await drawer.getByRole("combobox", { name: /^Category/ }).click();
  await page.getByRole("option", { name: new RegExp(CHANGE_CATEGORY_LABELS["cloud-console-and-iam"]) }).click();
  await drawer.getByRole("button", { name: "Save & submit", exact: true }).click();
  await expect(drawer).toBeHidden();

  // Requester viewing their own awaiting-approval change finds Return to draft in More actions, and no Approve or Edit.
  await page.goto("/changes/200");
  const waitingLine = page.getByText(/^(Waiting for another approver|No other approver in this workspace)$/);
  await expect(waitingLine).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve change", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit details", exact: true })).toHaveCount(0);

  // Return to draft via the More actions menu.
  await page.getByRole("button", { name: /^More actions for/ }).click();
  await page.getByRole("menuitem", { name: "Return to draft", exact: true }).click();
  const returnDialog = page.getByRole("dialog", { name: "Return change to draft?" });
  await expect(returnDialog).toBeVisible();
  await returnDialog.getByRole("textbox", { name: /^Reason/ }).fill("Adding rollback verification step.");
  await returnDialog.getByRole("button", { name: "Return to draft", exact: true }).click();
  await expect(returnDialog).toBeHidden();

  expect(api.writes.some((entry) =>
    entry.method === "POST"
    && entry.path === "/api/changes/200/return-to-draft"
    && entry.body.note === "Adding rollback verification step.",
  )).toBe(true);

  // Record returns to draft, the waiting line disappears, and Edit details + Submit for approval are available again.
  await expect(waitingLine).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit details", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Submit for approval", exact: true })).toBeVisible();

  // History preserves both the original submission and the return-to-draft entry.
  await page.getByRole("tab", { name: /History/ }).click();
  const historyList = page.getByRole("list", { name: "Change history" });
  await expect(historyList.getByRole("listitem")).toHaveCount(3);
  await expect(historyList.getByText("Adding rollback verification step.", { exact: true })).toBeVisible();
});

test("independent approver can reject an implemented unapproved emergency change from Peek and Record Page while requester cannot", async ({ page }) => {
  const implementedEmergency = makeChange({
    id: "106",
    title: "Emergency WAF rule bypass",
    category: "cloud-console-and-iam",
    changeType: "emergency",
    state: "implemented",
    requesterMemberId: "priya-shah",
    requester: person("priya-shah", "Priya Shah"),
    actualAt: "2026-12-06T09:00:00Z",
    implementedAt: "2026-12-06T09:05:00Z",
    implementedBy: person("priya-shah", "Priya Shah"),
    outcome: "successful",
    approvedAt: null,
    approvedBy: null,
    emergencyApprovalWindowHours: null,
    emergencyApprovalDueAt: null,
    emergencyApprovalStatus: "pending",
  });
  const api = await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    initialChanges: [implementedEmergency],
  });

  // 1. Requester Priya cannot reject her own implemented emergency change.
  await page.goto("/changes/106");
  await expect(page.getByRole("heading", { level: 1, name: implementedEmergency.title })).toBeVisible();
  await expect(page.getByRole("button", { name: `More actions for ${implementedEmergency.title}` })).toHaveCount(0);

  // 2. Independent approver Alex Kim sees Reject change in Peek MoreMenu and can reject on Record Page.
  api.setAccess(operatorAlex);
  await page.goto("/changes");
  await page.getByRole("link", { name: implementedEmergency.title }).click();
  const peek = page.getByRole("dialog", { name: implementedEmergency.title });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: `More actions for ${implementedEmergency.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Reject change" })).toBeVisible();

  await page.goto("/changes/106");
  await page.getByRole("button", { name: `More actions for ${implementedEmergency.title}` }).click();
  await page.getByRole("menuitem", { name: "Reject change" }).click();

  const rejectDialog = page.getByRole("dialog", { name: "Reject change" });
  await expect(rejectDialog).toBeVisible();
  await rejectDialog.getByRole("textbox", { name: /^Rejection reason/ }).fill("Rule scope was overly broad; revert required.");
  await rejectDialog.getByRole("button", { name: "Reject change", exact: true }).click();
  await expect(rejectDialog).toBeHidden();

  await expect(page.getByText("Rejected", { exact: true }).first()).toBeVisible();
  await page.getByRole("tab", { name: /Implementation/ }).click();
  await expect(page.getByText("Follow-up review rejected", { exact: true })).toBeVisible();
});

test("implementation drawer paginates evidence documents with Pagination and retains selections across pages", async ({ page }) => {
  const approvedChange = makeChange({
    id: "107",
    title: "Apply production database index",
    category: "production-database-manual",
    changeType: "normal",
    state: "approved",
    approvedAt: "2026-12-05T12:00:00Z",
    approvedBy: person("alex-kim", "Alex Kim"),
  });
  const api = await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    initialChanges: [approvedChange],
    documentPages: {
      "": { documents: [evidenceDocsFixture[0]!], nextBefore: "doc-cursor-2" },
      "doc-cursor-2": { documents: [evidenceDocsFixture[1]!], nextBefore: null },
    },
  });

  await page.goto("/changes/107");
  await page.getByRole("button", { name: "Record implementation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record implementation" });
  await expect(drawer).toBeVisible();

  await expect(drawer.getByRole("button", { name: /Load more documents/i })).toHaveCount(0);
  await drawer.getByRole("checkbox", { name: /Firewall before-and-after export/ }).check();

  const docPagination = drawer.getByRole("navigation", { name: "Evidence document pages" });
  await expect(docPagination).toBeVisible();
  await docPagination.getByRole("button", { name: /next/i }).click();

  await drawer.getByRole("checkbox", { name: /DNS zone verification screenshot/ }).check();
  const selectedTray = drawer.getByRole("list", { name: "Selected evidence documents" });
  await expect(selectedTray.getByText("Firewall before-and-after export")).toBeVisible();
  await expect(selectedTray.getByText("DNS zone verification screenshot")).toBeVisible();

  await drawer.getByLabel(/^Actual date \(UTC\)/).fill("2026-12-06");
  await drawer.getByRole("textbox", { name: /^Actual time \(UTC\)/ }).fill("13:00");
  await drawer.getByRole("radio", { name: /^Successful/ }).check();
  await drawer.getByRole("button", { name: "Record implementation", exact: true }).click();
  await expect(drawer).toBeHidden();

  const implWrite = api.writes.find((entry) => entry.path === "/api/changes/107/implement");
  expect(implWrite?.body.evidenceDocumentIds).toEqual(["501", "502"]);
});

test("offers Edit on a Draft change, hides Edit on an Awaiting approval change, and handles a raced 409 edit refusal", async ({ page }) => {
  const draftChange = makeChange({
    id: "108",
    title: "Tighten Okta admin session lifetime",
    category: "idp-and-sso-policies",
    changeType: "normal",
    state: "draft",
    requesterMemberId: "priya-shah",
    requester: person("priya-shah", "Priya Shah"),
  });
  const awaitingChange = makeChange({
    id: "109",
    title: "Rotate production KMS envelope key",
    category: "cloud-console-and-iam",
    changeType: "normal",
    state: "awaiting_approval",
    requesterMemberId: "priya-shah",
    requester: person("priya-shah", "Priya Shah"),
    submittedAt: "2026-12-06T09:30:00Z",
    submittedBy: person("priya-shah", "Priya Shah"),
  });
  const api = await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    initialChanges: [draftChange, awaitingChange],
  });

  // 1. Register peek: Edit details is offered for Draft and hidden for Awaiting approval.
  await page.goto("/changes");
  await page.getByRole("link", { name: draftChange.title }).click();
  const draftPeek = page.getByRole("dialog", { name: draftChange.title });
  await expect(draftPeek).toBeVisible();
  await draftPeek.getByRole("button", { name: `More actions for ${draftChange.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Edit details" })).toBeVisible();
  await page.keyboard.press("Escape");

  await page.goto("/changes?peek=change%3A109");
  const awaitingPeek = page.getByRole("dialog", { name: awaitingChange.title });
  await expect(awaitingPeek).toBeVisible();
  await awaitingPeek.getByRole("button", { name: `More actions for ${awaitingChange.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Edit details" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // 2. Full record page: Awaiting approval hides Edit details for both requester and another operator.
  await page.goto("/changes/109");
  await expect(page.getByRole("heading", { level: 1, name: awaitingChange.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit details", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: `More actions for ${awaitingChange.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Edit details" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  api.setAccess(operatorAlex);
  await page.goto("/changes/109");
  await expect(page.getByRole("button", { name: "Approve change", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit details", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: `More actions for ${awaitingChange.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Edit details" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // 3. Full record page: Draft offers Edit details, and a raced 409 from another tab surfaces wrong-state feedback.
  api.setAccess(operatorPriya);
  await page.goto("/changes/108");
  await expect(page.getByRole("button", { name: "Edit details", exact: true })).toBeVisible();
  await page.getByRole("button", { name: `More actions for ${draftChange.title}` }).click();
  await expect(page.getByRole("menuitem", { name: "Edit details" })).toBeVisible();
  await page.getByRole("menuitem", { name: "Edit details" }).click();

  const editDrawer = page.getByRole("dialog", { name: "Edit change record" });
  await expect(editDrawer).toBeVisible();

  // Simulate another tab submitting the draft before this tab saves its edit.
  api.changes.set("108", { ...draftChange, state: "awaiting_approval" });
  await editDrawer.getByRole("textbox", { name: /^Title/ }).fill("Updated title after concurrent submit");
  await editDrawer.getByRole("button", { name: "Save change", exact: true }).click();

  await expect(editDrawer).toBeVisible();
  await expect(editDrawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  expect(api.writes.some((entry) => entry.method === "PUT" && entry.path === "/api/changes/108")).toBe(true);
});

test("sole operator can close an implemented unapproved emergency change while a second approver blocks early close", async ({ page }) => {
  const emergencyRecord = makeChange({
    id: "110",
    title: "Emergency WAF rule isolation",
    category: "cloud-console-and-iam",
    changeType: "emergency",
    state: "implemented",
    requesterMemberId: "priya-shah",
    requester: person("priya-shah", "Priya Shah"),
    actualAt: "2026-12-06T09:00:00Z",
    implementedAt: "2026-12-06T09:05:00Z",
    implementedBy: person("priya-shah", "Priya Shah"),
    outcome: "successful",
    approvedAt: null,
    approvedBy: null,
    emergencyApprovalWindowHours: null,
    emergencyApprovalDueAt: null,
    emergencyApprovalStatus: "pending",
  });

  // 1. When another approver exists, the requester cannot close an unapproved emergency change early.
  await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    initialChanges: [emergencyRecord],
    approverMemberIds: ["priya-shah", "alex-kim"],
  });
  const approversCheck = page.waitForResponse((res) => res.url().includes("/api/workspace/members") && res.ok());
  await page.goto("/changes/110");
  await approversCheck;
  await expect(page.getByRole("heading", { level: 1, name: emergencyRecord.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Close without approval", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Close change", exact: true })).toHaveCount(0);
  await expect(page.getByText("Waiting for another approver", { exact: true })).toBeVisible();

  // 2. When Priya is the sole approver in the workspace, she can close the implemented emergency change without approval.
  await page.unrouteAll();
  const soloApi = await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    initialChanges: [emergencyRecord],
    approverMemberIds: ["priya-shah"],
  });
  await page.goto("/changes/110");
  await expect(page.getByRole("heading", { level: 1, name: emergencyRecord.title })).toBeVisible();
  await expect(page.getByText("No other approver in this workspace", { exact: true })).toBeVisible();

  const closeButton = page.getByRole("button", { name: "Close without approval", exact: true });
  await expect(closeButton).toBeVisible();
  await closeButton.click();

  const closeDialog = page.getByRole("dialog", { name: "Close emergency change without approval" });
  await expect(closeDialog).toBeVisible();
  await expect(closeDialog.getByRole("alert").filter({ hasText: /Closing without follow-up approval/i })).toBeVisible();
  await closeDialog.getByRole("textbox", { name: /^Closure note/ }).fill("Confirmed isolation remained stable after incident.");
  await closeDialog.getByRole("button", { name: "Close without approval", exact: true }).click();
  await expect(closeDialog).toBeHidden();

  expect(soloApi.writes.some((entry) => entry.method === "POST" && entry.path === "/api/changes/110/close")).toBe(true);
  await expect(page.getByText("Closed", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Implemented without approval", { exact: true }).first()).toBeVisible();

  // Implementation tab drops the misleading 0 count and reports actual approval outcome instead of "Closed".
  const implTab = page.getByRole("tab", { name: "Implementation", exact: true });
  await expect(implTab).toBeVisible();
  await implTab.click();
  const implRegion = page.getByRole("region", { name: "Implementation record" });
  await expect(implRegion.getByText("Implemented without approval", { exact: true })).toBeVisible();
  await expect(implRegion.getByText("Closed", { exact: true })).toHaveCount(0);

  // History tab renders the sole-operator waiver entry alongside the closer and their closure note.
  await page.getByRole("tab", { name: /History/ }).click();
  const historyList = page.getByRole("list", { name: "Change history" });
  await expect(historyList.getByText("Closed without approval", { exact: true })).toBeVisible();
  await expect(historyList.getByText(/Confirmed isolation remained stable after incident\./)).toBeVisible();
});

test("checklist step 1 requires an affected system only when the workspace has in-scope systems", async ({ page }) => {
  const withoutSystem = makeChange({
    id: "111",
    title: "Rotate edge wildcard key",
    description: "Renew expiring edge TLS certificate.",
    systemScopeEntryId: null,
    systemName: null,
    systemKind: null,
    riskImpactNote: "",
    testingNote: "",
    rollbackPlan: "",
    checklist: [false, false, false, false, false, false],
  });
  const withSystem = makeChange({
    ...withoutSystem,
    id: "112",
    title: "Rotate edge wildcard key with target system",
    systemScopeEntryId: "10",
    systemName: "Production AWS Account",
    systemKind: "environment",
    checklist: [true, false, false, false, false, false],
  });
  const emptyDescNoSystem = makeChange({
    ...withoutSystem,
    id: "113",
    title: "Draft missing description",
    description: "",
    checklist: [false, false, false, false, false, false],
  });

  // Client helper agrees across both workspace states and empty-description edge cases.
  expect(effectiveChecklist(withoutSystem, true)[0]).toBe(false);
  expect(effectiveChecklist(withSystem, true)[0]).toBe(true);
  expect(effectiveChecklist(withoutSystem, false)[0]).toBe(true);
  expect(effectiveChecklist(emptyDescNoSystem, false)[0]).toBe(false);
  expect(effectiveChecklist({ ...withSystem, description: "" }, true)[0]).toBe(false);

  // 1. Workspace WITH in-scope systems: missing target system leaves step 1 Not completed; recording a system completes it.
  await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    initialChanges: [withoutSystem, withSystem],
    systems: systemsFixture,
  });
  const systemsWithEntries = page.waitForResponse((res) => res.url().includes("/api/changes/systems") && res.ok());
  await page.goto("/changes/111");
  await systemsWithEntries;
  const checklist = page.getByRole("list", { name: "Approval and rollback checklist" });
  await expect(checklist.getByRole("listitem").nth(0).getByText("Not completed", { exact: true })).toBeVisible();

  await page.goto("/changes/112");
  await expect(checklist.getByRole("listitem").nth(0).getByText("Completed", { exact: true })).toBeVisible();

  // 2. Workspace with NO in-scope systems: System field is disabled, so step 1 completes with title + description alone,
  // while an empty description stays Not completed.
  await page.unrouteAll();
  await installWorkflowApi(page, {
    initialAccess: operatorPriya,
    initialChanges: [withoutSystem, emptyDescNoSystem],
    systems: [],
  });
  const emptySystems = page.waitForResponse((res) => res.url().includes("/api/changes/systems") && res.ok());
  await page.goto("/changes/111");
  await emptySystems;
  await expect(checklist.getByRole("listitem").nth(0).getByText("Completed", { exact: true })).toBeVisible();

  await page.goto("/changes/113");
  await expect(checklist.getByRole("listitem").nth(0).getByText("Not completed", { exact: true })).toBeVisible();
});

test("a change created on page 2 of a sorted register is not added to that page ahead of the read, and then shows where the server sorts it", async ({ page }) => {
  const second = makeChange({ id: "301", title: "Delta MDM policy", plannedAt: "2026-12-04T10:00:00Z" });
  const fourth = makeChange({ id: "302", title: "Foxtrot SSO policy", plannedAt: "2026-12-04T11:00:00Z" });
  const api = await installWorkflowApi(page, { initialAccess: operatorPriya, initialChanges: [second, fourth] });

  // The sorted second page: the server answers it from what it holds, and holds the read that follows the save until the
  // test lets it land, so the page on screen is the one the save left it.
  let release!: () => void;
  const landed = new Promise<void>((resolve) => { release = resolve; });
  const reads: URLSearchParams[] = [];
  await page.route(/\/api\/changes(?:\?|$)/, async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    reads.push(new URL(route.request().url()).searchParams);
    const saved = [...api.changes.values()].find((change) => change.title === "Echo TLS renewal");
    if (saved) await landed;
    const changes = saved ? [second, saved, fourth] : [second, fourth];
    return route.fulfill({
      json: {
        access: operatorPriya,
        changes,
        total: 30 + changes.length,
        nextAfter: null,
        hasMore: false,
        settings: { emergencyApprovalWindowHours: null, updatedAt: null, updatedBy: null },
      },
    });
  });

  await page.goto("/changes?sort=title_asc&page=2");
  const table = page.getByRole("table", { name: "Change records" });
  const titles = () => table.locator("tbody tr").getByRole("link").allInnerTexts();
  await expect.poll(titles).toEqual([second.title, fourth.title]);

  await page.getByRole("button", { name: "New change", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "New change record" });
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Echo TLS renewal");
  await drawer.getByRole("textbox", { name: /^Description/ }).fill("Renew the edge certificate.");
  await drawer.getByRole("combobox", { name: /^Category/ }).click();
  await page.getByRole("option", { name: new RegExp(CHANGE_CATEGORY_LABELS["dns-tls-and-email-auth"]) }).click();
  await drawer.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(drawer).toBeHidden();
  await expect.poll(() => api.writes.filter((write) => write.method === "POST" && write.path === "/api/changes").length).toBe(1);
  await expect.poll(() => reads.length).toBeGreaterThan(1);

  // Until the read lands, the page shows what it showed: the new change is not appended to its end.
  await expect(table.getByRole("link", { name: "Echo TLS renewal" })).toHaveCount(0);
  expect(await titles()).toEqual([second.title, fourth.title]);

  release();
  await expect.poll(titles).toEqual([second.title, "Echo TLS renewal", fourth.title]);
  expect(reads.at(-1)?.get("sort")).toBe("title_asc");
  expect(reads.at(-1)?.get("page")).toBe("2");
});
