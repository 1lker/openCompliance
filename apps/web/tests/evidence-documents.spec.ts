import { createHash } from "node:crypto";
import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { DocumentVersion, EvidenceDocument } from "../src/evidence-documents/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { expectNotSetUp } from "./support/notSetUp";
import { person } from "./support/people";
import { expectOneToastOnly } from "./support/toast";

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
    route.fulfill({ json: { access, memberIds: ["priya-shah", "alex-kim"], nextAfter: null } }));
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
  const versions = page.getByRole("table", { name: "Versions" });
  await expect(versions.getByRole("row").filter({ hasText: byScript.fileName })).toContainText("Backup script");
  const member = versions.getByRole("row").filter({ hasText: byMember.fileName });
  await expect(member).toContainText("Priya Shah");
  await expect(member).not.toContainText(/API token/);
});

test("uploads a document, adds a version and keeps the first version downloadable with its hash", { tag: "@matrix" }, async ({ page }) => {
  await sessions(page, operator);
  const api = documentApi(page);
  await api.install();
  await page.goto("/?view=evidence&section=documents");
  await expect(page.getByRole("heading", { name: "No documents yet" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Documents", exact: true })).toHaveAttribute("aria-current", "true");

  const first = Buffer.from("%PDF-1.7 Northwind access review, first quarter");
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeVisible();
  expect(api.uploads).toHaveLength(0);
  await drawer.locator("input[type=file]").setInputFiles({ name: "Access review Q1.pdf", mimeType: "application/pdf", buffer: first });
  await expect(drawer.getByRole("textbox", { name: /^Title/ })).toHaveValue("Access review Q1");
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeHidden();
  await expectOneToastOnly(page);
  expect(api.uploads[0]!.params.get("sha256")).toBe(sha256(first));
  expect(api.uploads[0]!.params.get("ownerMemberId")).toBe(operator.memberId);
  expect(api.uploads[0]!.contentType).toBe("application/pdf");

  const detail = page.getByRole("region", { name: "Access review Q1" });
  await expect(detail.getByRole("heading", { name: "Access review Q1" })).toBeVisible();
  const second = Buffer.from("%PDF-1.7 Northwind access review, second quarter");
  await detail.getByRole("button", { name: "Upload new version" }).click();
  const versionDrawer = page.getByRole("dialog", { name: "Upload new version" });
  await versionDrawer.locator("input[type=file]").setInputFiles({ name: "Access review Q2.pdf", mimeType: "application/pdf", buffer: second });
  await versionDrawer.getByRole("button", { name: "Upload" }).click();
  await expect(versionDrawer).toBeHidden();
  expect(api.uploads[1]!.path).toBe("/api/documents/1/versions");

  const rows = detail.getByRole("table", { name: "Versions" }).getByRole("row");
  await expect(rows).toHaveCount(3);
  await expect(detail.getByRole("link", { name: "Download version 1" }))
    .toHaveAttribute("href", "/api/documents/1/versions/1/download");
  expect(api.versions.get("1")!.at(-1)!.digest).toBe(sha256(first));
  await expect(detail.getByText(sha256(first))).toHaveCount(0);
  await expect(detail.getByRole("button", { name: "Copy SHA-256 hash" })).toHaveCount(2);
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations).toEqual([]);
});

test("refuses a file type outside the allow-list before uploading", async ({ page }) => {
  await sessions(page, operator);
  const api = documentApi(page);
  await api.install();
  await page.goto("/?view=evidence&section=documents");
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await drawer.locator("input[type=file]").setInputFiles({ name: "payload.html", mimeType: "text/html", buffer: Buffer.from("<script></script>") });
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeVisible();
  expect(api.uploads).toHaveLength(0);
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
  const posts = await storageNotSetUp(page);
  await page.goto("/?view=evidence&section=documents");
  await expectNotSetUp(page.getByRole("group", { name: "Document storage" }), { isOperator: true });
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No documents yet" })).toHaveCount(0);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByRole("link", { name: "Open Setup check" }).click();
  await expect(page).toHaveURL(/\/setup-check(?:\?|$)/);
  expect(posts).toEqual([]);
});

test("opens no upload form from Evidence when storage is not set up", async ({ page }) => {
  await sessions(page, operator);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  const posts = await storageNotSetUp(page);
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
  await expectNotSetUp(page.getByRole("group", { name: "Document storage" }), { isOperator: true });
  const detail = page.getByRole("region", { name: "Access review" });
  await expect(detail.getByRole("heading", { name: "Access review" })).toBeVisible();
  await expect(detail.getByRole("table", { name: "Versions" })).toBeVisible();
  await expect(detail.getByRole("button", { name: "Upload new version" })).toHaveCount(0);
  await expect(detail.getByRole("link", { name: /^Download version/ })).toHaveCount(0);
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

test("operators reach documents from Evidence and upload there when the workspace has no checks", async ({ page }) => {
  await sessions(page, operator);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  const api = documentApi(page);
  await api.install();
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "No checks yet" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Checks", exact: true })).toHaveAttribute("aria-current", "true");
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
  await expect(page.getByRole("link", { name: "Documents", exact: true })).toHaveAttribute("aria-current", "true");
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
  const versions = page.getByRole("table", { name: "Versions" });
  await expect(versions.getByRole("row")).toHaveCount(4);
  await expect(page.getByRole("link", { name: "Download version 1" })).toHaveCount(0);

  await page.getByRole("button", { name: "Show more" }).click();
  await expect(versions.getByRole("row")).toHaveCount(6);
  await expect(page.getByRole("link", { name: "Download version 1" }))
    .toHaveAttribute("href", "/api/documents/1/versions/1/download");
  await expect(page.getByRole("button", { name: "Show more" })).toHaveCount(0);
  expect(detailRequests).toEqual([null, "3"]);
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
  await expect(page.getByRole("table", { name: "Versions" }).getByRole("row")).toHaveCount(4);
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

test("accepts a .csv file that the browser reports as an Excel type and declares it as CSV", async ({ page }) => {
  await sessions(page, operator);
  const api = documentApi(page);
  await api.install();
  await page.goto("/?view=evidence&section=documents");
  await page.getByRole("button", { name: "Upload document" }).click();
  const drawer = page.getByRole("dialog", { name: "Upload document" });
  await drawer.locator("input[type=file]").setInputFiles({
    name: "Control owners.csv",
    mimeType: "application/vnd.ms-excel",
    buffer: Buffer.from("control,owner\nAC-1,priya-shah\n"),
  });
  await drawer.getByRole("button", { name: "Upload" }).click();
  await expect(drawer).toBeHidden();
  expect(api.uploads).toHaveLength(1);
  expect(api.uploads[0]!.contentType).toBe("text/csv");
  expect(api.uploads[0]!.params.get("fileName")).toBe("Control owners.csv");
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
  await page.getByRole("link", { name: "Open Setup check" }).click();
  await expect(page).toHaveURL(/\/setup-check(?:\?|$)/);
});
