import { createHash } from "node:crypto";
import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { DocumentVersion, EvidenceDocument } from "../src/evidence-documents/transport";
import type { components } from "../src/generated/schema";
import { routeChecks } from "./support/checkRoutes";
import { expectNotSetUp } from "./support/notSetUp";
import { person } from "./support/people";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const names: Record<string, string> = { "priya-shah": "Priya Shah", "alex-kim": "Alex Kim" };
const reviewer = { workspaceId: "northwind", memberId: "external-auditor", role: "reviewer" } satisfies WorkspaceAccess;
const limits = { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf", "image/png", "image/jpeg", "text/plain", "text/csv"] };
const documentsPath = /\/api\/documents(?:\?|$)/;

function sha256(bytes: Buffer) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

async function sessions(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: {
        access,
        memberIds: ["priya-shah", "alex-kim"],
        members: [
          { memberId: "priya-shah", displayName: "Priya Shah", role: "operator" },
          { memberId: "alex-kim", displayName: "Alex Kim", role: "operator" },
        ],
        nextAfter: null,
      },
    }));
}

/** Stateful document API that checks each declared hash against the uploaded bytes. */
function documentApi(page: Page) {
  const documents: EvidenceDocument[] = [];
  const versions = new Map<string, DocumentVersion[]>();
  const uploads: Array<{ path: string; params: URLSearchParams; contentType: string }> = [];

  async function store(route: Route, documentId: string | null) {
    const request = route.request();
    const url = new URL(request.url());
    const bytes = request.postDataBuffer() ?? Buffer.alloc(0);
    uploads.push({ path: url.pathname, params: url.searchParams, contentType: request.headers()["content-type"] ?? "" });
    if (url.searchParams.get("sha256") !== sha256(bytes)) {
      return route.fulfill({ status: 400, json: { error: "document_hash_mismatch" } });
    }
    const id = documentId ?? String(documents.length + 1);
    const history = versions.get(id) ?? [];
    const version: DocumentVersion = {
      version: history.length + 1,
      digest: sha256(bytes),
      sizeBytes: bytes.length,
      contentType: request.headers()["content-type"] ?? "",
      fileName: url.searchParams.get("fileName") ?? "",
      uploadedByMemberId: operator.memberId,
      uploadedBy: person(operator.memberId, "Priya Shah"),
      uploadedAt: `2026-12-0${history.length + 2}T09:00:00Z`,
    };
    history.unshift(version);
    versions.set(id, history);
    let document = documents.find((item) => item.id === id);
    if (!document) {
      document = {
        id,
        title: url.searchParams.get("title") ?? "",
        classification: url.searchParams.get("classification") as EvidenceDocument["classification"],
        ownerMemberId: url.searchParams.get("ownerMemberId") ?? "",
        owner: person(url.searchParams.get("ownerMemberId") ?? "", names[url.searchParams.get("ownerMemberId") ?? ""] ?? ""),
        createdByMemberId: operator.memberId,
        createdBy: person(operator.memberId, "Priya Shah"),
        createdAt: version.uploadedAt,
        versionCount: 0,
        currentVersion: version,
      };
      documents.unshift(document);
    }
    document.versionCount = history.length;
    document.currentVersion = version;
    return route.fulfill({ status: 201, json: { access: operator, document, version } });
  }

  return {
    uploads,
    versions,
    async install() {
      await page.route(documentsPath, (route) => {
        if (route.request().method() === "POST") return store(route, null);
        const search = new URL(route.request().url()).searchParams.get("search")?.toLowerCase() ?? "";
        const matching = documents.filter((item) => item.title.toLowerCase().includes(search));
        return route.fulfill({ json: { access: operator, limits, documents: matching, total: matching.length, nextBefore: null } });
      });
      await page.route(/\/api\/documents\/(\d+)\/versions(?:\?|$)/, (route) =>
        store(route, /\/api\/documents\/(\d+)\//.exec(route.request().url())![1]!));
      await page.route(/\/api\/documents\/(\d+)(?:\?|$)/, (route) => {
        const id = /\/api\/documents\/(\d+)/.exec(route.request().url())![1]!;
        const document = documents.find((item) => item.id === id);
        if (!document) return route.fulfill({ status: 404, json: { error: "not_found" } });
        return route.fulfill({ json: { access: operator, limits, document, versions: versions.get(id), nextBefore: null } });
      });
    },
  };
}

test("a version a token uploaded names the token, and a member's upload does not", async ({ page }) => {
  await sessions(page, operator);
  const version = (number: number, extra: Partial<DocumentVersion>): DocumentVersion => ({
    version: number, digest: `sha256:${String(number).repeat(64)}`, sizeBytes: 2048, contentType: "application/pdf",
    fileName: `register-v${number}.pdf`, uploadedByMemberId: operator.memberId, uploadedBy: person(operator.memberId, "Priya Shah"),
    uploadedAt: `2026-12-0${number + 1}T09:00:00Z`, ...extra,
  });
  const byScript = version(1, { uploadedThrough: "Backup script" });
  const byMember = version(2, {});
  const document: EvidenceDocument = {
    id: "7", title: "Access register", classification: "internal", ownerMemberId: operator.memberId,
    owner: person(operator.memberId, "Priya Shah"), createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"), createdAt: byScript.uploadedAt, versionCount: 2, currentVersion: byMember,
  };
  await page.route(documentsPath, (route) => route.fulfill({
    json: { access: operator, limits, documents: [document], total: 1, nextBefore: null },
  }));
  await page.route(/\/api\/documents\/7(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, limits, document, versions: [byMember, byScript], nextBefore: null },
  }));
  await page.goto("/?view=evidence&section=documents&document=7");
  const peek = page.getByRole("dialog", { name: "Access register" });
  const versions = peek.getByRole("list", { name: "Versions" });
  await expect(versions.getByRole("listitem").filter({ hasText: byScript.fileName })).toContainText("Backup script");
  const member = versions.getByRole("listitem").filter({ hasText: byMember.fileName });
  await expect(member).toContainText("Priya Shah");
  await expect(member).not.toContainText(/API token/);
});

test("uploads a document, pins it to a control on upload and from the peek, retries refused pins without a second upload or pin, adds a version and keeps the first version downloadable with its hash", async ({ page }) => {
  await sessions(page, operator);
  const api = documentApi(page);
  await api.install();
  const control = {
    id: "12",
    title: "Quarterly access review",
    objective: "Confirm timely access reviews.",
    scope: "Production",
    ownerMemberId: operator.memberId,
    ownerActive: true,
    owner: person(operator.memberId, "Priya Shah"),
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-01-12",
    createdByMemberId: operator.memberId,
    createdAt: "2026-12-01T09:00:00Z",
    revision: 2,
    revisedByMemberId: operator.memberId,
    revisedBy: person(operator.memberId, "Priya Shah"),
    revisedAt: "2026-12-01T12:00:00Z",
  } satisfies components["schemas"]["Control"];
  const recertification = { ...control, id: "14", title: "Access recertification", revision: 5 };
  const controls = [control, recertification];
  const pinWrites: components["schemas"]["PinDocumentVersion"][] = [];
  const pinnedControls: string[] = [];
  // Each control changes once before its first pin lands: that pin is refused, and the revision read
  // again after the refusal is the one a retry pins to.
  const refuseFirstPin = new Set([control.id, recertification.id]);
  const changedTo = new Map([[control.id, 3], [recertification.id, 6]]);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls, nextBefore: null } }));
  await page.route(/\/api\/controls\/(\d+)\/revisions(?:\?|$)/, (route) => {
    const id = /\/api\/controls\/(\d+)\//.exec(route.request().url())![1]!;
    const current = controls.find((item) => item.id === id)!;
    return route.fulfill({
      json: { access: operator, revisions: [{ ...current, revision: changedTo.get(id) ?? current.revision }], nextBefore: null },
    });
  });
  await page.route(/\/api\/controls\/(\d+)\/document-pins(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const controlId = /\/api\/controls\/(\d+)\//.exec(route.request().url())![1]!;
    const body = route.request().postDataJSON() as components["schemas"]["PinDocumentVersion"];
    pinWrites.push(body);
    pinnedControls.push(controlId);
    if (refuseFirstPin.delete(controlId)) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    const history = api.versions.get(body.documentId) ?? [];
    const targetVersion = history.find((item) => item.version === body.version) ?? history[0]!;
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        pin: {
          id: String(40 + pinWrites.length),
          controlId,
          controlRevision: body.expectedRevision,
          documentId: body.documentId,
          documentTitle: "Access review Q1",
          version: body.version,
          digest: targetVersion.digest,
          fileName: targetVersion.fileName,
          contentType: targetVersion.contentType,
          sizeBytes: targetVersion.sizeBytes,
          uploadedAt: targetVersion.uploadedAt,
          evidenceOn: body.evidenceOn,
          pinnedByMemberId: operator.memberId,
          pinnedByName: "Priya Shah",
          pinnedAt: "2026-12-10T10:00:00Z",
          latestVersion: history[0]!.version,
          newerVersionExists: false,
        } satisfies components["schemas"]["DocumentPin"],
      },
    });
  });

  await page.goto("/?view=evidence&section=documents");
  await expect(page.getByRole("heading", { name: "No documents yet" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Documents", exact: true })).toHaveAttribute("aria-current", "page");

  const first = Buffer.from("%PDF-1.7 Northwind access review, first quarter");
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeVisible();
  expect(api.uploads).toHaveLength(0);
  await drawer.locator("input[type=file]").setInputFiles({ name: "Access review Q1.pdf", mimeType: "application/pdf", buffer: first });
  await expect(drawer.getByRole("textbox", { name: /^Title/ })).toHaveValue("Access review Q1");
  const pinControls = drawer
    .getByRole("combobox", { name: /^Pin to controls/ })
    .or(drawer.getByRole("button", { name: /^Pin to controls/ }))
    .first();
  await expect(pinControls).toBeVisible();
  await pinControls.click();
  await expect(page.getByRole("option", { name: "Quarterly access review" })).toBeVisible();
  await page.getByRole("option", { name: "Quarterly access review" }).click();
  await page.keyboard.press("Escape");
  const uploadDate = drawer.getByLabel("Evidence date");
  await expect(uploadDate).toBeVisible();
  await uploadDate.fill("2026-12-10");
  await drawer.getByRole("button", { name: "Upload" }).click();
  // The control changed before the pin landed: the document is kept, and the drawer offers to pin it.
  await expect(drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ })).toBeVisible();
  expect(api.uploads).toHaveLength(1);
  expect(pinnedControls).toEqual(["12"]);
  await drawer.getByRole("button", { name: "Pin to control", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(api.uploads).toHaveLength(1);
  const region = notifications(page);
  await expect(region.getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
  let message = "";
  await expect.poll(async () => (message = (await region.innerText()).trim())).not.toBe("");
  await dismissToasts(page);
  // Checking <main> after dismissing the toast avoids counting the modal peek's toast outlet while still catching repeated text.
  await expect(page.getByRole("main").getByText(message, { exact: true })).toHaveCount(0);
  expect(api.uploads[0]!.params.get("sha256")).toBe(sha256(first));
  expect(api.uploads[0]!.params.get("ownerMemberId")).toBe(operator.memberId);
  expect(api.uploads[0]!.contentType).toBe("application/pdf");
  const uploadPin = {
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^pin-/),
    documentId: "1",
    version: 1,
    evidenceOn: "2026-12-10",
  };
  expect(pinWrites).toEqual([{ ...uploadPin, expectedRevision: 2 }, { ...uploadPin, expectedRevision: 3 }]);
  expect(pinnedControls).toEqual(["12", "12"]);

  const detail = page.getByRole("dialog", { name: "Access review Q1" });
  await expect(detail.getByRole("heading", { name: "Access review Q1" })).toBeVisible();
  const second = Buffer.from("%PDF-1.7 Northwind access review, second quarter");
  await detail.getByRole("button", { name: "Upload new version" }).click();
  const versionDrawer = page.getByRole("dialog", { name: "Upload new version" });
  await versionDrawer.locator("input[type=file]").setInputFiles({ name: "Access review Q2.pdf", mimeType: "application/pdf", buffer: second });
  await versionDrawer.getByRole("button", { name: "Upload" }).click();
  await expect(versionDrawer).toBeHidden();
  await dismissToasts(page);
  expect(api.uploads[1]!.path).toBe("/api/documents/1/versions");

  const versions = detail.getByRole("list", { name: "Versions" });
  await expect(versions.getByRole("listitem")).toHaveCount(2);
  await expect(versions.getByRole("link", { name: "Download version 1" }))
    .toHaveAttribute("href", "/api/documents/1/versions/1/download");
  await expect(versions.locator("code")).toHaveCount(0);
  expect(api.versions.get("1")!.at(-1)!.digest).toBe(sha256(first));
  const details = detail.getByRole("region", { name: "Details" });
  await expect(details.getByText(sha256(first))).toHaveCount(0);
  await expect(details.getByRole("button", { name: "Copy version 1 fingerprint" })).toBeVisible();
  await expect(details.getByRole("button", { name: "Copy version 2 fingerprint" })).toBeVisible();

  const pinFromPeek = detail.getByRole("button", { name: "Pin to control" });
  await expect(pinFromPeek).toBeVisible();
  await pinFromPeek.click();
  const pinDrawer = page.getByRole("dialog", { name: "Pin to control" });
  await expect(pinDrawer).toBeVisible();
  const controlsTrigger = pinDrawer
    .getByRole("combobox", { name: /^Controls/ })
    .or(pinDrawer.getByRole("button", { name: /^Controls/ }))
    .first();
  await expect(controlsTrigger).toBeVisible();
  await controlsTrigger.click();
  await expect(page.getByRole("option", { name: "Quarterly access review" })).toBeVisible();
  await page.getByRole("option", { name: "Quarterly access review" }).click();
  await page.getByRole("option", { name: "Access recertification" }).click();
  await page.keyboard.press("Escape");
  await pinDrawer.getByLabel("Evidence date").fill("2026-12-11");
  await pinDrawer.getByRole("button", { name: "Pin to control", exact: true }).click();
  // The second control changed: the first keeps its pin, and a retry pins only the second.
  await expect(pinDrawer.locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ })).toBeVisible();
  expect(pinnedControls.slice(2)).toEqual(["12", "14"]);
  await pinDrawer.getByRole("button", { name: "Pin to control", exact: true }).click();
  await expect(pinDrawer).toBeHidden();
  await expect(detail).toBeVisible();
  const peekPin = {
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^pin-/),
    documentId: "1",
    version: 2,
    evidenceOn: "2026-12-11",
  };
  expect(pinnedControls.slice(2)).toEqual(["12", "14", "14"]);
  expect(pinWrites.slice(2)).toEqual([
    { ...peekPin, expectedRevision: 2 },
    { ...peekPin, expectedRevision: 5 },
    { ...peekPin, expectedRevision: 6 },
  ]);
});

test("refuses a file type outside the allow-list before uploading", async ({ page }) => {
  await sessions(page, operator);
  const api = documentApi(page);
  await api.install();
  await page.goto("/?view=evidence&section=documents");
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  const uploadButton = drawer.getByRole("button", { name: "Upload" });
  await drawer.locator("input[type=file]").setInputFiles({ name: "payload.html", mimeType: "text/html", buffer: Buffer.from("<script></script>") });
  await uploadButton.click();
  await expect(drawer).toBeVisible();
  expect(api.uploads).toHaveLength(0);

  // Accepts a .csv file reported by the browser as an Excel MIME type and declares it as CSV.
  await drawer.locator("input[type=file]").setInputFiles({
    name: "Control owners.csv",
    mimeType: "application/vnd.ms-excel",
    buffer: Buffer.from("control,owner\nAC-1,priya-shah\n"),
  });
  await expect(uploadButton).toBeEnabled();
  await uploadButton.click();
  await expect(drawer).toBeHidden();
  expect(api.uploads).toHaveLength(1);
  expect(api.uploads[0]!.contentType).toBe("text/csv");
  expect(api.uploads[0]!.params.get("fileName")).toBe("Control owners.csv");
});

/** A server with no private storage still lists documents, and says so in `limits: null`. */
async function storageNotSetUp(page: Page) {
  const posts: string[] = [];
  await page.route(documentsPath, (route) => {
    if (route.request().method() === "POST") {
      posts.push(route.request().url());
      return route.fulfill({ status: 503, json: { error: "document_storage_unavailable" } });
    }
    return route.fulfill({ json: { access: operator, limits: null, documents: [], total: 0, nextBefore: null } });
  });
  return posts;
}

test("says document storage is not set up instead of offering an upload that would fail", async ({ page }) => {
  await sessions(page, operator);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  const posts = await storageNotSetUp(page);
  await page.goto("/?view=evidence&section=documents");
  await expectNotSetUp(page.getByRole("group", { name: "Document storage" }), { isOperator: true });
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No documents yet" })).toHaveCount(0);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", /\/docs\/evidence-documents\.md$/);
  // The operator gets the steps that turn it on, with the Compose file to add.
  const steps = page.getByRole("region", { name: "How to turn it on" }).getByRole("list", { name: "Steps to turn on document storage" });
  await expect(steps).toContainText("compose.evidence-store.yaml");
  expect(posts).toEqual([]);

  // Reaching Documents from Evidence likewise opens no upload form when storage is not set up.
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "No checks yet" })).toBeVisible();
  await page.getByRole("link", { name: "Documents", exact: true }).click();
  await expect(page).toHaveURL(/[?&]section=documents/);
  await expectNotSetUp(page.getByRole("group", { name: "Document storage" }), { isOperator: true });
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
  expect(posts).toEqual([]);
});

test("keeps existing documents readable and offers no new version or download while storage is not set up", async ({ page }) => {
  await sessions(page, operator);
  await page.route(documentsPath, (route) =>
    route.fulfill({ json: { access: operator, limits: null, documents: [reviewedDocument], total: 1, nextBefore: null } }));
  await page.route(/\/api\/documents\/1(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, limits: null, document: reviewedDocument, versions: [version(5)], nextBefore: null } }));
  await page.goto("/?view=evidence&section=documents&document=1");
  const detail = page.getByRole("dialog", { name: "Access review" });
  await expect(detail.getByRole("heading", { name: "Access review" })).toBeVisible();
  await expect(detail.getByRole("list", { name: "Versions" })).toBeVisible();
  await expect(detail.getByRole("button", { name: "Upload new version" })).toHaveCount(0);
  await expect(detail.getByRole("link", { name: /^Download version/ })).toHaveCount(0);
  await detail.getByRole("button", { name: "Close" }).click();
  await expect(detail).toHaveCount(0);
  await expectNotSetUp(page.getByRole("group", { name: "Document storage" }), { isOperator: true });
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
});

test("a server that loses its storage after the list loaded replaces the failed upload with the state", async ({ page }) => {
  await sessions(page, operator);
  let setUp = true;
  const posts: string[] = [];
  await page.route(documentsPath, (route) => {
    if (route.request().method() === "POST") {
      posts.push(route.request().url());
      return route.fulfill({ status: 503, json: { error: "document_storage_unavailable" } });
    }
    return route.fulfill({ json: { access: operator, limits: setUp ? limits : null, documents: [], total: 0, nextBefore: null } });
  });
  await page.goto("/?view=evidence&section=documents");
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await drawer.locator("input[type=file]").setInputFiles({
    name: "Retention schedule.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 Northwind retention schedule"),
  });
  setUp = false;
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeHidden();
  await expectNotSetUp(page.getByRole("group", { name: "Document storage" }), { isOperator: true });
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
  expect(posts).toHaveLength(1);
});

test("keeps reviewers out of the documents section", async ({ page }) => {
  await sessions(page, reviewer);
  let documentRequests = 0;
  await page.route(documentsPath, (route) => {
    documentRequests += 1;
    return route.fulfill({ status: 403, json: { error: "document_access_denied" } });
  });
  await page.goto("/?view=evidence&section=documents");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
  expect(documentRequests).toBe(0);
});

test("a 403 on Documents isolates the refusal to the tab and leaves Checks and Requests reachable", async ({ page }) => {
  await sessions(page, operator);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [], nextCursor: null } }));
  await page.route(/\/api\/workspace\/evidence-requests(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-11",
        counts: { collected: 0, dueSoon: 0, overdue: 0, stale: 0, neverProvided: 0, total: 0 },
        matching: 0,
        requests: [],
        nextAfter: null,
        owners: [],
        controls: [],
        frameworks: [],
      },
    }));
  await page.route(documentsPath, (route) =>
    route.fulfill({ status: 403, json: { error: "document_access_denied" } }));

  await page.goto("/evidence?section=documents");

  const denied = page.getByRole("alert").filter({
    has: page.getByRole("heading", { level: 2, name: "View unavailable" }),
  });
  await expect(denied).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);

  const checksTab = page.getByRole("link", { name: "Checks", exact: true });
  const requestsTab = page.getByRole("link", { name: "Requests", exact: true });
  await expect(checksTab).toBeVisible();
  await expect(requestsTab).toBeVisible();

  await checksTab.click();
  await expect(page).toHaveURL(/\/evidence(?:\?|$)/);
  await expect(page.getByRole("heading", { name: "No checks yet" })).toBeVisible();

  await page.getByRole("link", { name: "Requests", exact: true }).click();
  await expect(page).toHaveURL(/[?&]section=requests/);
  await expect(page.getByRole("status").filter({ hasText: "No evidence requests yet." })).toBeVisible();
});

function pagedDocument(id: string, title: string): EvidenceDocument {
  const version: DocumentVersion = {
    version: 1, digest: `sha256:${"1".repeat(64)}`, sizeBytes: 2048, contentType: "application/pdf", fileName: "register.pdf",
    uploadedByMemberId: operator.memberId, uploadedBy: person(operator.memberId, "Priya Shah"), uploadedAt: "2026-12-02T09:00:00Z",
  };
  return {
    id, title, classification: "internal", ownerMemberId: operator.memberId, owner: person(operator.memberId, "Priya Shah"),
    createdByMemberId: operator.memberId, createdBy: person(operator.memberId, "Priya Shah"), createdAt: version.uploadedAt,
    versionCount: 1, currentVersion: version,
  };
}

test("documents page by number: Next and Previous move one page, a reload keeps the page, and a failed page retries in place", async ({ page }) => {
  await sessions(page, operator);
  const pages: Record<string, { documents: EvidenceDocument[]; nextBefore: string | null }> = {
    "": { documents: [pagedDocument("30", "Backup policy")], nextBefore: "30" },
    "30": { documents: [pagedDocument("20", "Access review")], nextBefore: "20" },
    "20": { documents: [pagedDocument("10", "Change approval log")], nextBefore: null },
  };
  let failNext = false;
  await page.route(documentsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const before = new URL(route.request().url()).searchParams.get("before") ?? "";
    if (failNext && before !== "") {
      failNext = false;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    const answer = pages[before]!;
    return route.fulfill({ json: { access: operator, limits, documents: answer.documents, total: 3, nextBefore: answer.nextBefore } });
  });

  await page.goto("/?view=evidence&section=documents");
  const table = page.getByRole("table", { name: "Documents" });
  const pager = page.getByRole("navigation", { name: "Document pages" });
  await expect(table.getByRole("link", { name: "Backup policy", exact: true })).toBeVisible();

  await pager.getByRole("button", { name: /next/i }).click();
  await expect(table.getByRole("link", { name: "Access review", exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: "Backup policy", exact: true })).toHaveCount(0);
  await expect(page).toHaveURL(/[?&]page=2(?:&|$)/);

  await page.reload();
  await expect(table.getByRole("link", { name: "Access review", exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: "Backup policy", exact: true })).toHaveCount(0);

  // A page that cannot be read leaves the rows read last on screen, with Retry where the pager is.
  failNext = true;
  await pager.getByRole("button", { name: /next/i }).click();
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(table.getByRole("link", { name: "Access review", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(table.getByRole("link", { name: "Change approval log", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);

  await pager.getByRole("button", { name: /previous/i }).click();
  await expect(table.getByRole("link", { name: "Access review", exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: "Change approval log", exact: true })).toHaveCount(0);
});

test("a classification chosen on a later page starts the list again on page 1, and a reload keeps it and the page", async ({ page }) => {
  await sessions(page, operator);
  const reads: Array<{ classification: string | null; before: string | null }> = [];
  await page.route(documentsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const params = new URL(route.request().url()).searchParams;
    const classification = params.get("classification");
    const before = params.get("before");
    reads.push({ classification, before });
    const [newest, oldest] = classification === "restricted"
      ? [{ ...pagedDocument("40", "Key custody record"), classification: "restricted" as const },
        { ...pagedDocument("12", "Payroll export"), classification: "restricted" as const }]
      : [pagedDocument("30", "Backup policy"), pagedDocument("20", "Access review")];
    const documents = before ? [oldest] : [newest];
    return route.fulfill({ json: { access: operator, limits, documents, total: 2, nextBefore: before ? null : newest.id } });
  });

  await page.goto("/?view=evidence&section=documents&page=2");
  const table = page.getByRole("table", { name: "Documents" });
  const pager = page.getByRole("navigation", { name: "Document pages" });
  await expect(table.getByRole("link", { name: "Access review", exact: true })).toBeVisible();

  await page.getByRole("combobox", { name: "Classification" }).click();
  await page.getByRole("option", { name: "Restricted", exact: true }).click();
  await expect(page).toHaveURL(/[?&]classification=restricted(?:&|$)/);
  await expect(page).not.toHaveURL(/[?&]page=/);
  await expect(table.getByRole("link", { name: "Key custody record", exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: "Access review", exact: true })).toHaveCount(0);

  await pager.getByRole("button", { name: /next/i }).click();
  await expect(table.getByRole("link", { name: "Payroll export", exact: true })).toBeVisible();
  await expect(page).toHaveURL(/[?&]page=2(?:&|$)/);
  await expect(page).toHaveURL(/[?&]classification=restricted(?:&|$)/);

  reads.length = 0;
  await page.reload();
  await expect(table.getByRole("link", { name: "Payroll export", exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: "Key custody record", exact: true })).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Classification" })).toContainText("Restricted");
  expect(reads).toEqual([{ classification: "restricted", before: null }, { classification: "restricted", before: "40" }]);
});

test("a later page read for a search that is no longer current is dropped, and its refusal leaves the current list", async ({ page }) => {
  await sessions(page, operator);
  // Reads in this test never time out, so only the page itself can end the older read it no longer needs.
  await page.addInitScript(() => {
    AbortSignal.timeout = () => new AbortController().signal;
  });
  const olderPages: Route[] = [];
  await page.route(documentsPath, async (route) => {
    const params = new URL(route.request().url()).searchParams;
    if (params.has("before")) {
      olderPages.push(route);
      return;
    }
    const searched = params.has("search");
    const documents = [searched ? pagedDocument("2", "Access review") : pagedDocument("1", "Backup policy")];
    return route.fulfill({ json: { access: operator, limits, documents, total: documents.length, nextBefore: searched ? null : "1" } });
  });
  const isOlderPage = (request: { url(): string }) => new URL(request.url()).searchParams.has("before");

  await page.goto("/?view=evidence&section=documents");
  const table = page.getByRole("table", { name: "Documents" });
  const search = page.getByRole("searchbox", { name: "Search documents" });
  const next = page.getByRole("navigation", { name: "Document pages" }).getByRole("button", { name: /next/i });
  const staleAnswers = [
    { json: { access: operator, limits, documents: [pagedDocument("3", "Change approval log")], total: 1, nextBefore: null } },
    { status: 403, json: { error: "document_access_denied" } },
  ];
  for (const stale of staleAnswers) {
    await search.fill("");
    await expect(table.getByRole("link", { name: "Backup policy", exact: true })).toBeVisible();
    const olderPage = page.waitForRequest(isOlderPage);
    await next.click();
    await olderPage;
    // A search typed while the next page loads starts a new list on its first page, so that page is dropped.
    const dropped = page.waitForEvent("requestfailed", isOlderPage);
    await search.fill("acc");
    await dropped;
    await olderPages.shift()!.fulfill(stale).catch(() => undefined);
    await expect(table.getByRole("link", { name: "Access review", exact: true })).toBeVisible();
    await expect(table.getByRole("link", { name: "Change approval log", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
    await expect(page).not.toHaveURL(/[?&]page=/);
  }
});

test("operators reach documents from Evidence and upload there when the workspace has no checks", async ({ page }) => {
  await sessions(page, operator);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  const api = documentApi(page);
  await api.install();
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "No checks yet" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Checks", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { name: "No documents yet" })).toHaveCount(0);
  // DESIGN.md 4.6: uploading belongs to the Documents section; the checks section has no such action.
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);

  await page.getByRole("link", { name: "Documents", exact: true }).click();
  await expect(page).toHaveURL(/[?&]section=documents/);
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await expect(drawer).toBeVisible();
  await drawer.locator("input[type=file]").setInputFiles({
    name: "Information security policy.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 Northwind information security policy"),
  });
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeHidden();
  expect(api.uploads).toHaveLength(1);

  await page.goto("/?view=evidence");
  await page.getByRole("link", { name: "Documents", exact: true }).click();
  await expect(page.getByRole("link", { name: "Documents", exact: true })).toHaveAttribute("aria-current", "page");
});

test("retrying a failed upload sends the same request ID, and a new upload gets a new one", async ({ page }) => {
  await sessions(page, operator);
  const api = documentApi(page);
  await api.install();
  const requestIds: string[] = [];
  await page.route(documentsPath, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    requestIds.push(new URL(route.request().url()).searchParams.get("requestId") ?? "");
    return requestIds.length === 1 ? route.abort("connectionreset") : route.fallback();
  });
  await page.goto("/?view=evidence&section=documents");
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await drawer.locator("input[type=file]").setInputFiles({
    name: "Vendor review.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 Northwind vendor review"),
  });
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer.getByRole("alert")).toBeVisible();
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeHidden();
  expect(requestIds).toHaveLength(2);
  expect(requestIds[1]).toBe(requestIds[0]);

  const peek = page.getByRole("dialog", { name: "Vendor review" });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "Close" }).click();
  await expect(peek).toHaveCount(0);

  await page.getByRole("button", { name: "Upload document" }).click();
  await drawer.locator("input[type=file]").setInputFiles({
    name: "Vendor review.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 Northwind vendor review"),
  });
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeHidden();
  expect(requestIds).toHaveLength(3);
  expect(requestIds[2]).not.toBe(requestIds[0]);
});

function version(number: number): DocumentVersion {
  return {
    version: number,
    digest: sha256(Buffer.from(`Northwind access review, revision ${number}`)),
    sizeBytes: 2048 + number,
    contentType: "application/pdf",
    fileName: `Access review r${number}.pdf`,
    uploadedByMemberId: operator.memberId,
    uploadedBy: person(operator.memberId, "Priya Shah"),
    uploadedAt: `2026-12-0${number}T09:00:00Z`,
  };
}

const reviewedDocument: EvidenceDocument = {
  id: "1",
  title: "Access review",
  classification: "confidential",
  ownerMemberId: operator.memberId,
  owner: person(operator.memberId, "Priya Shah"),
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  createdAt: "2026-12-01T09:00:00Z",
  versionCount: 5,
  currentVersion: version(5),
};

/** One document with five versions, served as pages of three: the detail reports nextBefore until version 1. */
async function pagedVersions(page: Page) {
  const detailRequests: Array<string | null> = [];
  const detail = { isFailing: false };
  await page.route(documentsPath, (route) =>
    route.fulfill({ json: { access: operator, limits, documents: [reviewedDocument], total: 1, nextBefore: null } }));
  await page.route(/\/api\/documents\/1(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    detailRequests.push(before);
    if (detail.isFailing) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    const [versions, nextBefore] = before === "3" ? [[version(2), version(1)], null] : [[version(5), version(4), version(3)], "3"];
    return route.fulfill({ json: { access: operator, limits, document: reviewedDocument, versions, nextBefore } });
  });
  return { detail, detailRequests };
}

test("shows older versions of a document on request, so version 1 stays downloadable", async ({ page }) => {
  await sessions(page, operator);
  const { detailRequests } = await pagedVersions(page);
  await page.goto("/?view=evidence&section=documents&document=1");
  const peek = page.getByRole("dialog", { name: "Access review" });
  const versions = peek.getByRole("list", { name: "Versions" });
  await expect(versions.getByRole("listitem")).toHaveCount(3);
  await expect(peek.getByRole("link", { name: "Download version 1" })).toHaveCount(0);

  await peek.getByRole("button", { name: "Show more" }).click();
  await expect(versions.getByRole("listitem")).toHaveCount(5);
  await expect(peek.getByRole("link", { name: "Download version 1" }))
    .toHaveAttribute("href", "/api/documents/1/versions/1/download");
  await expect(peek.getByRole("button", { name: "Show more" })).toHaveCount(0);
  expect(detailRequests).toEqual([null, "3"]);
});

test("a failed Show more inside the document peek keeps loaded versions visible, warns inside the peek and recovers on Retry", async ({ page }) => {
  await sessions(page, operator);
  const { detail, detailRequests } = await pagedVersions(page);
  await page.goto("/evidence?section=documents&document=1");
  const peek = page.getByRole("dialog", { name: "Access review" });
  const versions = peek.getByRole("list", { name: "Versions" });
  await expect(versions.getByRole("listitem")).toHaveCount(3);
  await expect(peek.getByRole("link", { name: "Download version 1" })).toHaveCount(0);

  detail.isFailing = true;
  await peek.getByRole("button", { name: "Show more" }).click();
  await expect.poll(() => detailRequests).toEqual([null, "3"]);

  const warning = peek.getByRole("status").filter({ has: page.getByRole("button", { name: "Retry" }) });
  await expect(warning).toBeVisible();
  await expect(warning.getByRole("heading", { level: 3 })).toBeVisible();
  await expect(warning.locator("time")).toHaveAttribute("datetime", /\d{4}-\d{2}-\d{2}T/);
  await expect(versions.getByRole("listitem")).toHaveCount(3);
  await expect(versions).toContainText("Access review r5.pdf");
  await expect(page.locator("main").locator("button", { hasText: "Retry" })).toHaveCount(0);

  // Retrying while the server is still failing keeps the loaded versions and warning visible.
  await warning.getByRole("button", { name: "Retry" }).click();
  await expect.poll(() => detailRequests).toEqual([null, "3", "3"]);
  await expect(warning).toBeVisible();
  await expect(versions.getByRole("listitem")).toHaveCount(3);

  detail.isFailing = false;
  await warning.getByRole("button", { name: "Retry" }).click();
  await expect(warning).toHaveCount(0);
  await expect(versions.getByRole("listitem")).toHaveCount(5);
  await expect(peek.getByRole("link", { name: "Download version 1" }))
    .toHaveAttribute("href", "/api/documents/1/versions/1/download");
  await expect(peek.getByRole("button", { name: "Show more" })).toHaveCount(0);
  expect(detailRequests).toEqual([null, "3", "3", "3"]);
});

test("a failed Show more still warns and recovers inside the peek when the document list failed to load", async ({ page }) => {
  await sessions(page, operator);
  const { detail, detailRequests } = await pagedVersions(page);
  await page.route(documentsPath, (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  await page.goto("/evidence?section=documents&document=1");
  const peek = page.getByRole("dialog", { name: "Access review" });
  const versions = peek.getByRole("list", { name: "Versions" });
  await expect(versions.getByRole("listitem")).toHaveCount(3);

  detail.isFailing = true;
  await peek.getByRole("button", { name: "Show more" }).click();
  await expect.poll(() => detailRequests).toEqual([null, "3"]);

  const warning = peek.getByRole("status").filter({ has: page.getByRole("button", { name: "Retry" }) });
  await expect(warning).toBeVisible();
  await expect(warning.locator("time")).toHaveAttribute("datetime", /\d{4}-\d{2}-\d{2}T/);
  await expect(versions.getByRole("listitem")).toHaveCount(3);

  detail.isFailing = false;
  await warning.getByRole("button", { name: "Retry" }).click();
  await expect(warning).toHaveCount(0);
  await expect(versions.getByRole("listitem")).toHaveCount(5);
  await expect(peek.getByRole("link", { name: "Download version 1" }))
    .toHaveAttribute("href", "/api/documents/1/versions/1/download");
  expect(detailRequests).toEqual([null, "3", "3"]);
});

test("retries a document that failed to load", async ({ page }) => {
  await sessions(page, operator);
  const { detail } = await pagedVersions(page);
  detail.isFailing = true;
  await page.goto("/?view=evidence&section=documents&document=1");
  await expect(page.getByRole("alert").filter({ hasText: "Could not load this document" })).toBeVisible();
  await expect(page).not.toHaveTitle(/^Access review · /);
  detail.isFailing = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("heading", { name: "Access review", level: 2 })).toBeVisible();
  await expect(page).toHaveTitle(/^Access review · /);
  await expect(page.getByRole("list", { name: "Versions" }).getByRole("listitem")).toHaveCount(3);
});

test("an answer without a document's record or a version's uploader fails to load instead of showing made-up details", async ({ page }) => {
  await sessions(page, operator);
  await page.route(documentsPath, (route) => route.fulfill({
    json: { access: operator, limits, documents: [{ id: "1", title: "Access review" }], total: 1, nextBefore: null },
  }));
  await page.goto("/?view=evidence&section=documents");
  await expect(page.getByRole("alert").filter({ hasText: "Could not load documents" })).toBeVisible();

  await pagedVersions(page);
  await page.route(/\/api\/documents\/1(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, limits, document: reviewedDocument, versions: [{ ...version(5), uploadedBy: undefined }], nextBefore: null },
  }));
  await page.goto("/?view=evidence&section=documents&document=1");
  await expect(page.getByRole("alert").filter({ hasText: "Could not load this document" })).toBeVisible();
});

test("uploads from the header while the document list is loading or after it failed", async ({ page }) => {
  await sessions(page, operator);
  const api = documentApi(page);
  await api.install();
  let releaseList = () => {};
  const listHeld = new Promise<void>((resolve) => { releaseList = resolve; });
  const list = { isFailing: true };
  await page.route(documentsPath, async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    await listHeld;
    return list.isFailing ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fallback();
  });
  await page.goto("/?view=evidence&section=documents");
  await expect(page.getByRole("status", { name: "Loading documents" })).toBeVisible();
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await expect(drawer).toBeVisible();
  releaseList();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toBeHidden();

  await expect(page.getByRole("alert").filter({ hasText: "Could not load documents" })).toBeVisible();
  list.isFailing = false;
  await page.getByRole("button", { name: "Upload document" }).click();
  await drawer.locator("input[type=file]").setInputFiles({
    name: "Retention schedule.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 Northwind retention schedule"),
  });
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeHidden();
  expect(api.uploads).toHaveLength(1);
  await expect(page.getByRole("heading", { name: "Retention schedule", level: 2 })).toBeVisible();
});

test("a list that finds storage not set up while the upload form asks to discard leaves the page usable", async ({ page }) => {
  await sessions(page, operator);
  let release = () => {};
  const listed = new Promise<void>((resolve) => { release = resolve; });
  await page.route(documentsPath, async (route) => {
    await listed;
    await route.fulfill({ json: { access: operator, limits: null, documents: [], total: 0, nextBefore: null } });
  });
  await page.goto("/?view=evidence&section=documents");
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await drawer.locator("input[type=file]").setInputFiles({ name: "summary.txt", mimeType: "text/plain", buffer: Buffer.from("summary") });
  await page.keyboard.press("Escape");
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toBeVisible();
  release();
  // The page says storage is not set up, closes the form, and the question goes with it.
  await expectNotSetUp(page.getByRole("group", { name: "Document storage" }), { isOperator: true });
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", /\/docs\/evidence-documents\.md$/);
});

test("opening a document title marks the row selected, opens the peek with facts and fingerprints in Details, and closes cleanly", async ({ page }) => {
  await page.addInitScript(() => {
    const copied: string[] = [];
    (window as unknown as { __copied: string[] }).__copied = copied;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (text: string) => {
          copied.push(text);
        },
      },
    });
  });
  await sessions(page, operator);
  const secondDocument: EvidenceDocument = {
    id: "2",
    title: "Backup procedure",
    classification: "internal",
    ownerMemberId: "alex-kim",
    owner: person("alex-kim", "Alex Kim"),
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-12-01T09:00:00Z",
    versionCount: 1,
    currentVersion: { ...version(1), fileName: "backup-procedure.pdf" },
  };
  await page.route(documentsPath, (route) =>
    route.fulfill({ json: { access: operator, limits, documents: [reviewedDocument, secondDocument], total: 2, nextBefore: null } }));
  await page.route(/\/api\/documents\/1(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, limits, document: reviewedDocument, versions: [version(5), version(4)], nextBefore: null } }));

  await page.goto("/evidence?section=documents");

  const table = page.getByRole("table", { name: "Documents" });
  const firstRow = table.getByRole("row").filter({ hasText: "Access review" });
  const classificationCell = firstRow.getByRole("cell", { name: "Confidential" });
  await expect(classificationCell).toBeVisible();
  await expect(classificationCell.locator("svg")).toHaveCount(0);

  await firstRow.getByRole("link", { name: "Access review", exact: true }).click();
  await expect(page).toHaveURL((url) => url.searchParams.get("section") === "documents" && url.searchParams.get("document") === "1");
  await expect(page.locator('table[aria-label="Documents"] a[aria-current="true"]')).toHaveText("Access review");

  const peek = page.getByRole("dialog", { name: "Access review" });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("button", { name: "Close" })).toBeVisible();

  const facts = peek.locator("dl").first();
  await expect(facts.getByRole("term")).toHaveText(["Owner", "Classification", "Last uploaded"]);
  await expect(facts).toContainText("Priya Shah");
  await expect(facts).toContainText("Confidential");
  await expect(facts.locator("dd").nth(1).locator("svg")).toHaveCount(0);

  const versions = peek.getByRole("list", { name: "Versions" });
  await expect(versions.getByRole("listitem")).toHaveCount(2);
  await expect(versions.locator("code")).toHaveCount(0);
  await expect(versions.getByRole("button")).toHaveCount(0);

  const details = peek.getByRole("region", { name: "Details" });
  const copyLatest = details.getByRole("button", { name: "Copy version 5 fingerprint" });
  await expect(copyLatest).toBeVisible();
  await copyLatest.click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { __copied: string[] }).__copied))
    .toEqual([version(5).digest]);

  await peek.getByRole("button", { name: "Close" }).click();
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL((url) => url.searchParams.get("section") === "documents" && !url.searchParams.has("document"));
  await expect(table.getByRole("link", { name: "Access review", exact: true })).not.toHaveAttribute("aria-current", "true");

  await firstRow.getByRole("link", { name: "Access review", exact: true }).click();
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL((url) => url.searchParams.get("section") === "documents" && !url.searchParams.has("document"));
});

test("opening Upload new version from the peek hides the peek until the upload drawer closes", async ({ page }) => {
  await sessions(page, operator);
  await pagedVersions(page);

  await page.goto("/evidence?section=documents&document=1");
  const peek = page.getByRole("dialog", { name: "Access review" });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "Upload new version" }).click();

  const upload = page.getByRole("dialog", { name: "Upload new version" });
  await expect(upload).toBeVisible();
  await expect(peek).toHaveCount(0);

  await upload.getByRole("button", { name: "Cancel" }).click();
  await expect(upload).toHaveCount(0);
  await expect(peek).toBeVisible();
});

test("a missing document shows Document unavailable with a link back and hides Upload document", async ({ page }) => {
  await sessions(page, operator);
  await page.route(documentsPath, (route) =>
    route.fulfill({ json: { access: operator, limits, documents: [reviewedDocument], total: 1, nextBefore: null } }));
  await page.route(/\/api\/documents\/999(?:\?|$)/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/evidence?section=documents&document=999");
  await expect(page.getByRole("heading", { name: "Document unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Back to documents" })).toHaveCount(0);

  const back = page.getByRole("link", { name: "Back to documents", exact: true });
  await expect(back).toHaveAttribute("href", "/evidence?section=documents");
  await back.click();

  await expect(page).toHaveURL((url) => url.searchParams.get("section") === "documents" && !url.searchParams.has("document"));
  await expect(page.getByRole("heading", { name: "Document unavailable" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Upload document" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Access review", exact: true })).toBeVisible();
});

test("choosing a different owner in the upload drawer uses the person picker and prompts before discarding", async ({ page }) => {
  await sessions(page, operator);
  const api = documentApi(page);
  await api.install();

  await page.goto("/evidence?section=documents");
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await expect(drawer.getByRole("button", { name: "Clear selection" })).toBeVisible();
  await drawer.getByRole("button", { name: "Clear selection" }).click();
  await drawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: /Alex Kim/ }).click();

  await page.keyboard.press("Escape");
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing" }).click();
  await expect(discard).toHaveCount(0);
  await expect(drawer).toBeVisible();

  await drawer.locator("input[type=file]").setInputFiles({
    name: "Backup verification.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 Northwind backup verification"),
  });
  await drawer.getByRole("button", { name: "Upload document" }).click();
  await expect(drawer).toBeHidden();
  expect(api.uploads).toHaveLength(1);
  expect(api.uploads[0]!.params.get("ownerMemberId")).toBe("alex-kim");
});
