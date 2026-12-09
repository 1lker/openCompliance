import { formatAnswerLabel, type QuestionnaireAnswers } from "./questionnaireRules";
import {
  dataSharedLabels,
  tierLabels,
  type AnswerType,
  type ReviewQuestion,
  type Vendor,
  type VendorReviewQuestionsResponse,
  type VendorTier,
} from "./transport";

const ANSWER_TYPE_LABELS: Record<AnswerType, string> = {
  short_text: "Short text",
  yes_no: "Yes / No",
  yes_no_na: "Yes / No / Not applicable",
  single_choice: "Single choice",
  multi_choice: "Multiple choice",
  date: "Date (YYYY-MM-DD)",
  document_or_url: "Document or URL",
};

/**
 * Neutralizes spreadsheet formula injection on untrusted free-text CSV cells by prefixing a
 * leading `'` (matching `csv_safe_cell` in the API's roster export).
 */
export function csvSafeCell(value: string): string {
  if (
    value.startsWith("\t")
    || value.startsWith("\r")
    || value.startsWith("\n")
    || /^[=+\-@]/.test(value.trimStart())
  ) {
    return `'${value}`;
  }
  return value;
}

/** Formats one RFC 4180 CSV field with formula-injection neutralization. */
export function escapeCsvField(value: string): string {
  const safe = csvSafeCell(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replaceAll("\"", "\"\"")}"`;
  }
  return safe;
}

/** Builds a clean ASCII filename prefix from a vendor name and tier. */
export function questionnaireFileSlug(vendorName: string, tier: VendorTier): string {
  const normalized = vendorName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60);
  return `${normalized || "vendor"}-${tier}-review-questionnaire`;
}

function optionsSummary(question: ReviewQuestion): string {
  if (question.answerType === "yes_no") return "Yes; No";
  if (question.answerType === "yes_no_na") return "Yes; No; Not applicable";
  return (question.options ?? []).map((option) => option.label).join("; ");
}

/** Builds a deterministic UTF-8 CSV (CRLF line endings) ready to send to the vendor or attach to a review. */
export function buildQuestionnaireCsv(
  questionSet: VendorReviewQuestionsResponse,
  answers: Readonly<QuestionnaireAnswers>,
): string {
  const domainTitles = new Map(questionSet.domains.map((domain) => [domain.id, domain.title]));
  const header = [
    "question_id",
    "domain",
    "question",
    "answer_type",
    "options",
    "condition",
    "evidence_expected",
    "answer",
  ];
  const rows = [
    header.map(escapeCsvField).join(","),
    ...questionSet.questions.map((question) => [
      question.id,
      domainTitles.get(question.domain) ?? question.domain,
      question.text,
      ANSWER_TYPE_LABELS[question.answerType],
      optionsSummary(question),
      question.conditionalOn?.note ?? "",
      question.evidenceExpected,
      formatAnswerLabel(question, answers[question.id]),
    ].map(escapeCsvField).join(",")),
  ];
  return `${rows.join("\r\n")}\r\n`;
}

/** Builds a deterministic JSON export of the vendor's matched question set and any entered answers. */
export function buildQuestionnaireJson(
  vendor: Pick<Vendor, "id" | "name">,
  questionSet: VendorReviewQuestionsResponse,
  answers: Readonly<QuestionnaireAnswers>,
  exportedOn: string,
): string {
  const payload = {
    vendorId: vendor.id,
    vendorName: vendor.name,
    tier: questionSet.tier,
    dataShared: questionSet.dataShared,
    reviewMustExamineOneOf: questionSet.reviewMustExamineOneOf,
    exportedOn,
    sourceNote: questionSet.sourceNote,
    licenceNote: questionSet.licenceNote,
    domains: questionSet.domains.map((domain) => ({
      id: domain.id,
      title: domain.title,
      description: domain.description,
    })),
    questions: questionSet.questions.map((question) => {
      const raw = answers[question.id];
      const formatted = formatAnswerLabel(question, raw);
      return {
        id: question.id,
        domain: question.domain,
        text: question.text,
        answerType: question.answerType,
        ...(question.options && question.options.length > 0 ? { options: question.options } : {}),
        conditionalOn: question.conditionalOn,
        evidenceExpected: question.evidenceExpected,
        answer: formatted || null,
      };
    }),
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}

/** Escapes HTML special characters so untrusted vendor names or answers never inject markup. */
export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("\"", "&quot;")
    .replaceAll("'", "&#39;");
}

/** Builds a standalone, print-friendly HTML document for sending to a vendor or printing to PDF. */
export function buildPrintableQuestionnaireHtml(
  vendor: Pick<Vendor, "name" | "service">,
  questionSet: VendorReviewQuestionsResponse,
  answers: Readonly<QuestionnaireAnswers>,
  exportedOn: string,
): string {
  const byDomain = new Map<string, ReviewQuestion[]>();
  for (const question of questionSet.questions) {
    const list = byDomain.get(question.domain) ?? [];
    list.push(question);
    byDomain.set(question.domain, list);
  }

  const sections = questionSet.domains.map((domain) => {
    const questions = byDomain.get(domain.id) ?? [];
    if (questions.length === 0) return "";
    const items = questions.map((question) => {
      const choices = optionsSummary(question);
      const answer = formatAnswerLabel(question, answers[question.id]);
      return `
        <article class="question">
          <h3><span class="qid">${escapeHtml(question.id)}</span> ${escapeHtml(question.text)}</h3>
          <p class="meta">Answer type: ${escapeHtml(ANSWER_TYPE_LABELS[question.answerType])}${choices ? ` · Options: ${escapeHtml(choices)}` : ""}</p>
          ${question.conditionalOn ? `<p class="meta">Applies when: ${escapeHtml(question.conditionalOn.note)}</p>` : ""}
          <p class="meta">Evidence expected: ${escapeHtml(question.evidenceExpected)}</p>
          <div class="answer">${answer ? escapeHtml(answer) : "&nbsp;"}</div>
        </article>`;
    }).join("\n");
    return `
      <section class="domain">
        <h2>${escapeHtml(domain.title)}</h2>
        ${items}
      </section>`;
  }).join("\n");

  const title = `${vendor.name} — Vendor review questionnaire`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${escapeHtml(title)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #111827; margin: 2rem auto; max-width: 52rem; line-height: 1.5; padding: 0 1.25rem; }
    header { border-bottom: 1px solid #d1d5db; padding-bottom: 1rem; margin-bottom: 1.5rem; }
    h1 { font-size: 1.5rem; margin: 0 0 0.5rem; }
    .facts { display: flex; flex-wrap: wrap; gap: 0.5rem 1.5rem; font-size: 0.875rem; color: #374151; margin: 0; }
    .domain { margin: 1.5rem 0; }
    .domain h2 { font-size: 1.125rem; border-bottom: 1px solid #e5e7eb; padding-bottom: 0.25rem; margin: 0 0 1rem; }
    .question { margin: 0 0 1.25rem; break-inside: avoid; }
    .question h3 { font-size: 0.95rem; font-weight: 600; margin: 0 0 0.25rem; }
    .qid { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; color: #4b5563; margin-right: 0.35rem; }
    .meta { font-size: 0.8125rem; color: #4b5563; margin: 0.15rem 0; }
    .answer { margin-top: 0.45rem; border: 1px solid #9ca3af; border-radius: 0.25rem; min-height: 2.25rem; padding: 0.45rem 0.6rem; font-size: 0.9rem; white-space: pre-wrap; }
    footer { border-top: 1px solid #d1d5db; margin-top: 2rem; padding-top: 1rem; font-size: 0.75rem; color: #4b5563; }
    @media print { body { margin: 0; max-width: none; padding: 0; } }
  </style>
</head>
<body>
  <header>
    <h1>${escapeHtml(title)}</h1>
    <p class="facts">
      <span><strong>Tier:</strong> ${escapeHtml(tierLabels[questionSet.tier])}</span>
      <span><strong>Data shared:</strong> ${escapeHtml(dataSharedLabels[questionSet.dataShared])}</span>
      <span><strong>Questions:</strong> ${questionSet.questions.length}</span>
      <span><strong>Date:</strong> ${escapeHtml(exportedOn)}</span>
    </p>
  </header>
  <main>
    ${sections}
  </main>
  <footer>
    <p>${escapeHtml(questionSet.sourceNote)}</p>
    <p>${escapeHtml(questionSet.licenceNote)}</p>
  </footer>
</body>
</html>`;
}

/** Triggers a browser download for a generated UTF-8 text file (CSV, JSON, or standalone HTML). */
export function downloadTextFile(content: string, fileName: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Opens a standalone printable questionnaire tab and triggers the browser print dialog.
 * Falls back to downloading the standalone printable HTML file when pop-ups are blocked.
 */
export function printQuestionnaireDocument(html: string, fallbackFileName: string): "printed" | "downloaded" {
  const popup = window.open("", "_blank");
  if (!popup) {
    downloadTextFile(html, fallbackFileName, "text/html;charset=utf-8");
    return "downloaded";
  }
  try {
    popup.opener = null;
  } catch {
    // Some browsers disallow mutating opener on newly opened windows.
  }
  popup.document.open();
  popup.document.write(html);
  popup.document.close();
  popup.focus();
  popup.print();
  return "printed";
}
