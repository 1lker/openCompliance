import { createHash } from "node:crypto";
import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { DocumentVersion, EvidenceDocument } from "../src/evidence-documents/transport";
import type { components } from "../src/generated/schema";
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
      await page.route("**/api/required-documents", (route) => route.fulfill({
        json: { access: operator, items: [], nextAfter: null, counts: { missing: 0, dueOrStale: 0, collected: 0 } },
      }));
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

test("uploads a document, pins it to a control on upload and from the peek, retries refused pins without a second upload or pin, adds a version and keeps the first version downloadable with its hash", { tag: "@narrow" }, async ({ page }) => {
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
  const uploadDate = drawer.getByRole("combobox", { name: "Evidence date" });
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
  await pinDrawer.getByRole("combobox", { name: "Evidence date" }).fill("2026-12-11");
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
