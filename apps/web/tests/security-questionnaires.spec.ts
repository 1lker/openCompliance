import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Questionnaire = components["schemas"]["SecurityQuestionnaire"];
type Question = components["schemas"]["SecurityQuestion"];
type LibraryAnswer = components["schemas"]["QuestionnaireAnswer"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const priya = { id: "priya-shah", displayName: "Priya Shah" };

function question(position: number, text: string, extra: Partial<Question> = {}): Question {
  return {
    position,
    section: "Access control",
    question: text,
    answer: null,
    state: "open",
    source: null,
    sourceAnswerId: null,
    sourcePolicyId: null,
    sourcePolicyRevision: null,
    sourceTitle: null,
    revision: 0,
    updatedBy: null,
    updatedAt: null,
    ...extra,
  };
}

/** A small API over one workspace's questionnaires and answer library, holding what the screen wrote. */
async function routeQuestionnaires(page: Page) {
  const writes: Array<{ method: string; path: string; body: Record<string, unknown> }> = [];
  const library: LibraryAnswer[] = [{
    id: "11",
    question: "Do you encrypt data at rest?",
    answer: "Yes. Customer data is encrypted at rest with AES-256.",
    revision: 0,
    updatedBy: priya,
    updatedAt: "2027-01-02T09:00:00Z",
  }];
  let header: Omit<Questionnaire, "questionCount" | "approvedCount" | "suggestedCount"> | null = null;
  let questions: Question[] = [];
  const detail = () => {
    const questionnaire: Questionnaire = {
      ...header!,
      questionCount: questions.length,
      approvedCount: questions.filter((row) => row.state === "approved").length,
      suggestedCount: questions.filter((row) => row.state === "suggested").length,
    };
    return { access: operator, questionnaire, questions };
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/questionnaire-answers(?:\/[^?]*)?(?:\?|$)/, async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      const q = new URL(request.url()).searchParams.get("q")?.toLowerCase() ?? "";
      const answers = library.filter((entry) => !q || `${entry.question} ${entry.answer}`.toLowerCase().includes(q));
      return route.fulfill({ json: { access: operator, answers, nextBefore: null } });
    }
    const body = request.postDataJSON() as Record<string, unknown>;
    writes.push({ method: request.method(), path: new URL(request.url()).pathname, body });
    const added: LibraryAnswer = {
      id: String(20 + library.length), question: String(body.question), answer: String(body.answer),
      revision: 0, updatedBy: priya, updatedAt: "2027-01-05T09:00:00Z",
    };
    library.push(added);
    return route.fulfill({ status: 201, json: { access: operator, answer: added } });
  });
  await page.route(/\/api\/security-questionnaires(?:\/[^?]*)?(?:\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (request.method() === "GET") {
      if (path.endsWith("/export")) {
        return route.fulfill({
          body: "Section,Question,Answer\r\n",
          headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": "attachment; filename=\"questionnaire-3.csv\"" },
        });
      }
      if (path.split("/")[3]) return header ? route.fulfill({ json: detail() }) : route.fulfill({ status: 404, json: { error: "not_found" } });
      const status = url.searchParams.get("status") ?? "open";
      const listed = header && header.status === status ? [detail().questionnaire] : [];
      return route.fulfill({ json: { access: operator, questionnaires: listed, nextBefore: null } });
    }
    const body = request.postDataJSON() as Record<string, unknown>;
    writes.push({ method: request.method(), path, body });
    if (path === "/api/security-questionnaires") {
      header = {
        id: "3", title: String(body.title), requester: String(body.requester), dueOn: (body.dueOn as string | undefined) ?? null,
        createdBy: priya, createdAt: "2027-01-04T09:00:00Z", status: "open", completedBy: null, completedAt: null, overdue: false,
      };
      questions = [question(1, "Do you encrypt customer data at rest?"), question(2, "Do you require multi-factor authentication?")];
      return route.fulfill({ status: 201, json: detail() });
    }
    if (path.endsWith("/suggestions")) {
      questions = questions.map((row) => row.position !== 1 ? row : {
        ...row, answer: library[0]!.answer, state: "suggested", source: "library", sourceAnswerId: "11",
        sourceTitle: library[0]!.question, revision: row.revision + 1,
      });
      return route.fulfill({ json: { ...detail(), filled: 1 } });
    }
    if (path.endsWith("/complete")) {
      header = { ...header!, status: "completed", completedBy: priya, completedAt: "2027-01-06T09:00:00Z" };
      return route.fulfill({ json: detail() });
    }
    const position = Number(path.split("/")[5]);
    questions = questions.map((row) => row.position !== position ? row : {
      ...row,
      answer: (body.answer as string | null | undefined) ?? row.answer,
      state: body.approved ? "approved" : "drafted",
      revision: row.revision + 1,
      updatedBy: priya,
      updatedAt: "2027-01-05T09:00:00Z",
    });
    return route.fulfill({ json: detail() });
  });
  return writes;
}

test("uploads a questionnaire, takes a suggestion from the library, answers the rest and completes it", async ({ page }) => {
  const writes = await routeQuestionnaires(page);
  await page.goto("/audits/questionnaires");
  await expect(page.getByRole("heading", { name: "No open questionnaires" })).toBeVisible();

  await page.getByRole("button", { name: "Upload questionnaire" }).first().click();
  const upload = page.getByRole("dialog", { name: "Upload questionnaire" });
  await upload.getByLabel("File", { exact: true }).setInputFiles({
    name: "Acme vendor review.csv",
    mimeType: "text/csv",
    buffer: Buffer.from("Section,Question\nAccess control,Do you encrypt customer data at rest?\n"),
  });
  await expect(upload.getByLabel("Name", { exact: true })).toHaveValue("Acme vendor review");
  await upload.getByLabel("Sent by").fill("Acme Corp");
  await upload.getByRole("button", { name: "Upload" }).click();
  await expect(upload).toHaveCount(0);
  expect(writes[0]).toEqual({
    method: "POST",
    path: "/api/security-questionnaires",
    body: {
      workspaceId: "northwind",
      memberId: "priya-shah",
      requestId: expect.any(String),
      title: "Acme vendor review",
      requester: "Acme Corp",
      file: Buffer.from("Section,Question\nAccess control,Do you encrypt customer data at rest?\n").toString("base64"),
    },
  });

  await expect(page.getByRole("heading", { level: 1, name: "Acme vendor review" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Complete" })).toBeDisabled();
  await page.getByRole("button", { name: "Suggest answers" }).click();
  const questionsTable = page.getByRole("table", { name: "Questions" });
  await expect(questionsTable.getByRole("link")).toHaveCount(1);

  // Approve the suggestion as it is.
  await questionsTable.getByRole("link", { name: "Do you encrypt customer data at rest?" }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByLabel("Answer", { exact: true })).toHaveValue("Yes. Customer data is encrypted at rest with AES-256.");
  await drawer.getByRole("checkbox", { name: /^Approved/ }).check();
  await drawer.getByRole("button", { name: "Save" }).click();
  await expect(drawer).toHaveCount(0);

  // Write the other answer and add it to the library.
  await page.getByRole("link", { name: "Unanswered 1" }).click();
  await page.getByRole("table", { name: "Questions" }).getByRole("link", { name: "Do you require multi-factor authentication?" }).click();
  await drawer.getByRole("checkbox", { name: /^Approved/ }).check();
  await drawer.getByRole("button", { name: "Save" }).click();
  await expect(drawer).toContainText("Write an answer before approving it.");
  await drawer.getByLabel("Answer", { exact: true }).fill("Yes, for every member and administrator.");
  await drawer.getByRole("checkbox", { name: /^Add to the answer library/ }).check();
  await drawer.getByRole("button", { name: "Save" }).click();
  await expect(drawer).toHaveCount(0);

  await page.getByRole("button", { name: "Complete" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Complete this questionnaire?" });
  await confirm.getByRole("button", { name: "Complete" }).click();
  await expect(confirm).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Complete" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Suggest answers" })).toHaveCount(0);

  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV" }).click();
  expect((await download).suggestedFilename()).toBe("questionnaire-3.csv");

  expect(writes.slice(1).map(({ method, path, body }) => ({ method, path, body: { ...body, workspaceId: undefined, memberId: undefined } }))).toEqual([
    { method: "POST", path: "/api/security-questionnaires/3/suggestions", body: {} },
    { method: "PUT", path: "/api/security-questionnaires/3/questions/1", body: { revision: 1, answer: "Yes. Customer data is encrypted at rest with AES-256.", approved: true } },
    { method: "PUT", path: "/api/security-questionnaires/3/questions/2", body: { revision: 0, answer: "Yes, for every member and administrator.", approved: true } },
    { method: "POST", path: "/api/questionnaire-answers", body: { requestId: expect.any(String), question: "Do you require multi-factor authentication?", answer: "Yes, for every member and administrator." } },
    { method: "POST", path: "/api/security-questionnaires/3/complete", body: {} },
  ]);
});

test("the answer library is searched by words and grows from the Add answer drawer", async ({ page }) => {
  const writes = await routeQuestionnaires(page);
  await page.goto("/audits/questionnaires?status=library");
  const table = page.getByRole("table", { name: "Answer library" });
  await expect(table.getByRole("link", { name: "Do you encrypt data at rest?" })).toBeVisible();

  await page.getByRole("searchbox", { name: "Search answers" }).fill("backups");
  await expect(page.getByRole("heading", { name: "No answers match" })).toBeVisible();
  await expect(page).toHaveURL(/q=backups/);
  await page.getByRole("searchbox", { name: "Search answers" }).fill("");

  await page.getByRole("button", { name: "Add answer" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Add answer" });
  await drawer.getByLabel("Question").fill("Do you test restoring backups?");
  await drawer.getByLabel("Answer").fill("Yes, every quarter.");
  await drawer.getByRole("button", { name: "Add answer" }).click();
  await expect(drawer).toHaveCount(0);
  await expect(table.getByRole("link", { name: "Do you test restoring backups?" })).toBeVisible();
  expect(writes).toEqual([{
    method: "POST",
    path: "/api/questionnaire-answers",
    body: { workspaceId: "northwind", memberId: "priya-shah", requestId: expect.any(String), question: "Do you test restoring backups?", answer: "Yes, every quarter." },
  }]);
});
