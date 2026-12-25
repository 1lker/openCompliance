import { strToU8, zipSync } from "fflate";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { expectOneToastOnly } from "./support/toast";
import { expectPressNamesMissingField, fieldErrors } from "./support/submitReason";

type Revision = components["schemas"]["PolicyRevision"];
type Policy = components["schemas"]["PolicySummary"];
const actor = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;
const inForce: Revision = {
  policyId: "49", revision: 1, title: "Deployment access policy", draftEdits: 0, state: "in_force", change: null,
  content: "Purpose.\n\nAccess is reviewed yearly.\n\nOwners approve access.",
  createdAt: "2026-11-02T08:31:12Z", createdByMemberId: "priya-shah", createdBy: person("priya-shah", "Priya Shah"),
  submission: { submittedAt: "2026-11-02T08:35:00Z", submittedByMemberId: "priya-shah", submittedBy: person("priya-shah", "Priya Shah") },
  review: { decision: "approved", reason: "Independent approval for the deployment team.", reviewedAt: "2026-11-02T09:12:21Z",
    reviewedByMemberId: actor.memberId, reviewedBy: person(actor.memberId, "Marcus Lee"), singleOperator: false },
  publication: { publishedAt: "2026-11-02T09:12:21Z", publishedByMemberId: actor.memberId, publishedBy: person(actor.memberId, "Marcus Lee"),
    effectiveFrom: "2026-11-02",
    nextReviewOn: "2027-11-02", supersedesRevision: null, approvalRecorded: true },
};
const draft: Revision = {
  ...inForce, revision: 2, state: "in_review", content: "Purpose.\n\nAccess is reviewed every quarter.\n\nOwners approve access.",
  createdAt: "2026-12-02T12:34:50Z", createdByMemberId: actor.memberId, createdBy: person(actor.memberId, "Marcus Lee"),
  change: { class: "material", reason: null },
  submission: { submittedAt: "2026-12-02T12:40:00Z", submittedByMemberId: actor.memberId, submittedBy: person(actor.memberId, "Marcus Lee") },
  review: null, publication: null,
};
const summary: Policy = {
  id: "49", title: draft.title, currentRevision: 2, currentState: "in_review", latestPublishedRevision: 1,
  lastPublishedAt: inForce.publication!.publishedAt, createdAt: inForce.createdAt, createdByMemberId: "priya-shah",
  createdBy: person("priya-shah", "Priya Shah"), ownerMemberId: "priya-shah", owner: person("priya-shah", "Priya Shah"), reviewIntervalMonths: 12, inForceRevision: 1, effectiveFrom: "2026-11-02",
  nextReviewOn: "2027-11-02", reviewDue: false, retiredAt: null, trustCenter: null,
};
const overdue: Policy = {
  ...summary, id: "12", title: "Acceptable use policy", currentRevision: 3, currentState: "in_force", latestPublishedRevision: 3,
  lastPublishedAt: "2025-10-01T09:00:00Z", inForceRevision: 3, ownerMemberId: "dana-okafor", owner: person("dana-okafor", "Dana Okafor"),
  effectiveFrom: "2025-10-01", nextReviewOn: "2026-10-01", reviewDue: true,
};
const overdueRevision: Revision = {
  ...inForce,
  policyId: "12",
  revision: 3,
  title: overdue.title,
  state: "in_force",
  content: "Company devices and accounts are used for authorised work.",
  createdAt: "2025-10-01T08:00:00Z",
  createdByMemberId: "dana-okafor",
  createdBy: person("dana-okafor", "Dana Okafor"),
  publication: {
    publishedAt: "2025-10-01T09:00:00Z",
    publishedByMemberId: actor.memberId,
    publishedBy: person(actor.memberId, "Marcus Lee"),
    effectiveFrom: "2025-10-01",
    nextReviewOn: "2026-10-01",
    supersedesRevision: 2,
    approvalRecorded: true,
  },
};
const changes = [
  { kind: "unchanged", text: "Purpose.\n" },
  { kind: "removed", text: "Access is reviewed yearly." },
  { kind: "added", text: "Access is reviewed every quarter." },
  { kind: "unchanged", text: "\nOwners approve access." },
];

type FixtureOptions = {
  policies?: Policy[];
  currentRevision?: Revision;
  history?: Revision[];
};

async function fixture(page: Page, options: Policy[] | FixtureOptions = {}) {
  const {
    policies: initialPolicies = [summary, overdue],
    currentRevision = draft,
    history,
  } = Array.isArray(options) ? { policies: options } : options;
  let policies = [...initialPolicies];
  const reviews: components["schemas"]["ReviewPolicy"][] = [];
  const revisions: components["schemas"]["RevisePolicy"][] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const q = new URL(route.request().url()).searchParams.get("q");
    const matching = q
      ? policies.filter((policy) => policy.title.toLowerCase().includes(q.toLowerCase()))
      : policies;
    return route.fulfill({ json: { access: actor, policies: matching, nextBefore: null } });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], nextAfter: null } }));
  await page.route("**/api/program/policies/49", (route) => route.fulfill({
    json: { access: actor, policy: summary, currentRevision, lastPublishedRevision: inForce, inForceRevision: inForce },
  }));
  await page.route("**/api/program/policies/12", (route) => route.fulfill({
    json: { access: actor, policy: overdue, currentRevision: overdueRevision, lastPublishedRevision: overdueRevision, inForceRevision: overdueRevision },
  }));
  await page.route(/\/api\/program\/policies\/49\/comparison\?/, (route) =>
    route.fulfill({ json: { access: actor, from: inForce, to: currentRevision, changes } }));
  await page.route(/\/api\/program\/policies\/49\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, links: [], nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/49\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.route("**/api/program/policies/49/revisions/2/review", (route) => {
    reviews.push(route.request().postDataJSON());
    return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
  });
  await page.route(/\/api\/program\/policies\/49\/revisions(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      revisions.push(route.request().postDataJSON());
      return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    }
    if (history) return route.fulfill({ json: { access: actor, revisions: history, nextBefore: null } });
    return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
  });
  await page.goto("/?view=policies");
  return {
    reviews,
    revisions,
    setPolicies: (next: Policy[]) => { policies = [...next]; },
  };
}

/** The library's rows: one paged table, or one table for each group of the library. */
function policyList(page: Page) {
  return page.getByRole("main");
}

/** A PDF of one page that draws `content`, with an embedded picture named `Im0`. */
function pdf(content: string): Buffer {
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /Im0 6 0 R >> >> >>",
    `<< /Length ${content.length} >>\nstream\n${content}\nendstream`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    "<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceGray /Length 1 >>\nstream\n0\nendstream",
  ];
  const body = objects.map((object, index) => `${index + 1} 0 obj\n${object}\nendobj\n`).join("");
  return Buffer.from(`%PDF-1.4\n${body}trailer\n<< /Root 1 0 R /Size 7 >>\n%%EOF\n`);
}

/** A Word file of one paragraph with a picture beside its text. */
function wordWithPicture(): Buffer {
  const parts = {
    "word/document.xml": `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><w:body>
      <w:p><w:r><w:t>Lock your screen.</w:t></w:r><w:r><w:drawing><a:blip/></w:drawing></w:r></w:p></w:body></w:document>`,
  };
  return Buffer.from(zipSync(Object.fromEntries(Object.entries(parts).map(([name, text]) => [name, strToU8(text)]))));
}

async function open(page: Page, title: string = draft.title) {
  const row = policyList(page).getByRole("link", { name: title, exact: true });
  await expect(row).toBeVisible();
  await row.press("Enter");
  const peek = page.getByRole("dialog", { name: title });
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page.getByRole("heading", { name: title, level: 1 })).toBeFocused();
}

test("approving another author's revision skips self-approval confirmation and Decision switch clears rejected dates", async ({ page }) => {
  const peerDraft: Revision = {
    ...draft,
    draftEdits: 2,
    createdByMemberId: "priya-shah",
    createdBy: person("priya-shah", "Priya Shah"),
  };
  const { reviews } = await fixture(page, { currentRevision: peerDraft });
  await open(page);
  await page.getByRole("button", { name: "Review revision", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "Review revision" });
  const approve = drawer.getByRole("radio", { name: /^Approve/ });
  const requestChanges = drawer.getByRole("radio", { name: /^Request changes/ });
  const effectiveFrom = drawer.getByLabel("Effective from (UTC)", { exact: true });
  const nextReview = drawer.getByRole("combobox", { name: "Next review" });
  const submit = drawer.getByRole("button", { name: "Record review", exact: true });

  await approve.check();
  await drawer.getByLabel(/^Review reason/i).fill("Reviewed independently.");
  await effectiveFrom.fill("4 Jan 2027");
  await effectiveFrom.press("Enter");
  await expect(fieldErrors(drawer)).toHaveCount(0);

  await nextReview.fill("not a date");
  await nextReview.press("Enter");
  await expectPressNamesMissingField(drawer, submit);
  expect(reviews).toHaveLength(0);

  await requestChanges.check();
  await approve.check();
  await expect(nextReview).toHaveValue("");
  await expect(effectiveFrom).toHaveValue("4 Jan 2027");
  await expect(fieldErrors(drawer)).toHaveCount(0);

  await effectiveFrom.fill("not a date");
  await effectiveFrom.press("Enter");
  await expectPressNamesMissingField(drawer, submit);
  expect(reviews).toHaveLength(0);

  await requestChanges.check();
  await approve.check();
  await expect(effectiveFrom).toHaveValue("4 Jan 2027");
  await expect(fieldErrors(drawer)).toHaveCount(0);

  expect(reviews).toEqual([]);
  await submit.press("Enter");
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect.poll(() => reviews.length).toBe(1);
  expect(reviews[0]).toMatchObject({ expectedDraftEdits: 2, decision: "approved", singleOperator: false, effectiveFrom: "2027-01-04", nextReviewOn: null });

  // Approving from the list names the same version of the draft.
  await page.goto("/?view=policies");
  await policyList(page).getByRole("checkbox", { name: new RegExp(peerDraft.title) }).check();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const batch = page.getByRole("dialog", { name: /^Approve/ }).or(page.getByRole("alertdialog", { name: /^Approve/ }));
  await batch.getByRole("textbox").fill("Reviewed independently.");
  await batch.getByRole("button", { name: "Approve 1 policy", exact: true }).click();
  await expect.poll(() => reviews.length).toBe(2);
  expect(reviews[1]).toMatchObject({ expectedDraftEdits: 2, decision: "approved", singleOperator: false });
});

test("a new policy drawer names what is missing, restores focus on cancel, and confirms save with one toast", async ({ page }) => {
  const created: Revision = { ...inForce, policyId: "77", revision: 1, title: "Vendor access policy", state: "draft",
    content: "Purpose.\n\nVendors get access only for the work they are contracted for.", change: null, submission: null,
    review: null, publication: null, createdAt: "2026-12-04T08:00:00Z", createdByMemberId: actor.memberId,
    createdBy: person(actor.memberId, "Marcus Lee") };
  const createdSummary: Policy = { ...summary, id: "77", title: created.title, currentRevision: 1, currentState: "draft",
    latestPublishedRevision: null, lastPublishedAt: null, createdAt: created.createdAt, createdByMemberId: actor.memberId,
    createdBy: person(actor.memberId, "Marcus Lee"), ownerMemberId: actor.memberId, owner: person(actor.memberId, "Marcus Lee"),
    inForceRevision: null, effectiveFrom: null, nextReviewOn: null, reviewDue: false };
  let policies: Policy[] = [summary, overdue];
  const creates: unknown[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: actor, policies, nextBefore: null } });
    creates.push(route.request().postDataJSON());
    policies = [createdSummary, ...policies];
    return route.fulfill({ status: 201, json: { access: actor, revision: created } });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], nextAfter: null } }));
  await page.route("**/api/program/policies/77", (route) => route.fulfill({
    json: { access: actor, policy: createdSummary, currentRevision: created, lastPublishedRevision: null, inForceRevision: null },
  }));
  await page.route(/\/api\/program\/policies\/77\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.goto("/?view=policies");

  const create = page.getByRole("button", { name: "New policy", exact: true });
  await expect(create).toBeEnabled();
  await create.press("Enter");
  const drawer = page.getByRole("dialog", { name: "New policy" });
  const save = drawer.getByRole("button", { name: "Save draft", exact: true });
  await expect(drawer.getByLabel(/^Policy title/i)).toBeVisible();
  await expectPressNamesMissingField(drawer, save);
  await drawer.getByRole("button", { name: "Cancel", exact: true }).press("Enter");
  await expect(drawer).toHaveCount(0);
  await expect(create).toBeFocused();

  await create.press("Enter");
  await expect(fieldErrors(drawer)).toHaveCount(0);
  await expectPressNamesMissingField(drawer, save);
  const titleReason = await fieldErrors(drawer).first().textContent();

  await drawer.getByLabel(/^Policy title/i).fill(created.title);
  await expectPressNamesMissingField(drawer, save);
  expect(await fieldErrors(drawer).first().textContent()).not.toBe(titleReason);
  expect(creates).toHaveLength(0);

  await drawer.getByLabel(/^Policy text/i).fill(created.content);
  await expect(fieldErrors(drawer)).toHaveCount(0);

  await save.press("Enter");
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("heading", { name: created.title, level: 1 })).toBeVisible();
  expect(creates).toHaveLength(1);
  await expectOneToastOnly(page);

  // A picture the draft of a Word file does not hold is named. A PDF becomes a draft with the words on its pages, where a note mark must not change a number, and a scan becomes no draft at all.
  const imports: components["schemas"]["ImportPolicy"][] = [];
  await page.route("**/api/program/policies/import", (route) => {
    imports.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: { access: actor, revision: created, picturesLeftOut: imports.at(-1)?.fileName === "Remote work.docx" ? 1 : 0 } });
  });
  await page.goto("/?view=policies");
  await page.getByRole("button", { name: "More policy actions" }).click();
  await page.getByRole("menuitem", { name: /^Import policies/ }).click();
  const dialog = page.getByRole("dialog", { name: "Import policies" });
  await dialog.locator("input[type=file]").setInputFiles([
    { name: "Vendor access.pdf", mimeType: "application/pdf",
      buffer: pdf("BT /F1 20 Tf 72 760 Td (Vendor access policy) Tj /F1 11 Tf 0 -40 Td (Vendors get access only for) Tj 0 -14 Td (contracted work, for 72) Tj /F1 7 Tf 4 Ts (1) Tj 0 Ts /F1 11 Tf ( hours.) Tj ET") },
    { name: "Remote work.docx", mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", buffer: wordWithPicture() },
    { name: "Scanned.pdf", mimeType: "application/pdf", buffer: pdf("q 595 0 0 842 0 0 cm /Im0 Do Q") },
  ]);
  await dialog.getByRole("button", { name: "Import 3 files" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("main").getByText("Scanned.pdf")).toBeVisible();
  await expect(page.getByRole("main").getByText("Some pictures or embedded files were left out: Remote work.docx")).toBeVisible();
  // The scan is not among them: it never reaches the server.
  expect(imports.map(({ fileName }) => fileName)).toEqual(["Vendor access.md", "Remote work.docx"]);
  expect(imports.slice(0, 1).map(({ fileName, fileContent }) => [fileName, Buffer.from(fileContent, "base64").toString("utf8")])).toEqual([
    ["Vendor access.md", "# Vendor access policy\n\nVendors get access only for contracted work, for 72¹ hours."],
  ]);
});
