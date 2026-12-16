import { i18n } from "../i18n";
import { formatDate } from "../ui/format";
import { formatInlineCount, translate } from "./labels";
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
  get short_text() { return translate("shortText"); },
  get yes_no() { return translate("booleanAnswer"); },
  get yes_no_na() { return translate("nullableAnswer"); },
  get single_choice() { return translate("singleChoice"); },
  get multi_choice() { return translate("multipleChoice"); },
  get date() { return translate("dateYYYYMMDD"); },
  get document_or_url() { return translate("documentOrURL"); },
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
  if (question.answerType === "yes_no") return translate("booleanOptions");
  if (question.answerType === "yes_no_na") return translate("nullableOptions");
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

const PRINT_STYLES = [
  'body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #111827; margin: 2rem auto; max-width: 52rem; line-height: 1.5; padding: 0 1.25rem; }',
  "header { border-bottom: 1px solid #d1d5db; padding-bottom: 1rem; margin-bottom: 1.5rem; }",
  ".logo { display: block; max-width: 12rem; max-height: 3rem; margin: 0 0 1.25rem; }",
  "h1 { font-size: 1.5rem; margin: 0 0 0.5rem; }",
  ".facts { display: flex; flex-wrap: wrap; gap: 0.5rem 1.5rem; font-size: 0.875rem; color: #374151; margin: 0; }",
  ".domain { margin: 1.5rem 0; }",
  ".domain h2 { font-size: 1.125rem; border-bottom: 1px solid #e5e7eb; padding-bottom: 0.25rem; margin: 0 0 1rem; }",
  ".question { margin: 0 0 1.25rem; break-inside: avoid; }",
  ".question h3 { font-size: 0.95rem; font-weight: 600; margin: 0 0 0.25rem; }",
  ".meta { font-size: 0.8125rem; color: #4b5563; margin: 0.15rem 0; }",
  ".answer { margin-top: 0.45rem; border: 1px solid #9ca3af; border-radius: 0.25rem; min-height: 2.25rem; padding: 0.45rem 0.6rem; font-size: 0.9rem; white-space: pre-wrap; }",
  "footer { border-top: 1px solid #d1d5db; margin-top: 2rem; padding-top: 1rem; font-size: 0.75rem; color: #4b5563; }",
  "@media print { body { margin: 0; max-width: none; padding: 0; } }",
].join("\n");

function createTextElement(doc: Document, tag: string, text: string, className?: string): HTMLElement {
  const element = doc.createElement(tag);
  if (className) element.className = className;
  element.textContent = text;
  return element;
}

function createFactSpan(doc: Document, label: string, value: string): HTMLSpanElement {
  const span = doc.createElement("span");
  span.append(createTextElement(doc, "strong", label), doc.createTextNode(` ${value}`));
  return span;
}

/**
 * Populates `doc` with the printable questionnaire using DOM nodes only (no `document.write` or HTML strings).
 * `logoSource` is the workspace's logo, which stands above the title: a `data:` image address for a file that
 * leaves the app, or the app's own logo address for a page the app opens (its content policy allows images from
 * the app only, so a `data:` address would be blocked there). Any other address is left out.
 */
export function populatePrintableQuestionnaireDocument(
  doc: Document,
  vendor: Pick<Vendor, "name">,
  questionSet: VendorReviewQuestionsResponse,
  answers: Readonly<QuestionnaireAnswers>,
  exportedOn: string,
  logoSource?: string | null,
): void {
  const title = translate("printTitle", { name: vendor.name });
  doc.documentElement.lang = i18n.language;
  doc.head.replaceChildren();
  doc.body.replaceChildren();

  const meta = doc.createElement("meta");
  meta.setAttribute("charset", "utf-8");
  const titleEl = createTextElement(doc, "title", title);
  const styleEl = createTextElement(doc, "style", PRINT_STYLES);
  doc.head.append(meta, titleEl, styleEl);

  const header = doc.createElement("header");
  if (
    logoSource
    && (/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(logoSource)
      || logoSource.startsWith(`${window.location.origin}/api/workspace/logo`))
  ) {
    const logo = doc.createElement("img");
    logo.className = "logo";
    logo.alt = "";
    logo.src = logoSource;
    header.append(logo);
  }
  header.append(createTextElement(doc, "h1", title));
  const facts = doc.createElement("p");
  facts.className = "facts";
  facts.append(
    createFactSpan(doc, translate("printTier"), tierLabels[questionSet.tier]),
    createFactSpan(doc, translate("printData"), dataSharedLabels[questionSet.dataShared]),
    createFactSpan(doc, translate("printQuestions"), formatInlineCount(questionSet.questions.length)),
    createFactSpan(doc, translate("printDate"), i18n.language === "en" ? exportedOn : formatDate(exportedOn)),
  );
  header.append(facts);

  const byDomain = new Map<string, ReviewQuestion[]>();
  for (const question of questionSet.questions) {
    const list = byDomain.get(question.domain) ?? [];
    list.push(question);
    byDomain.set(question.domain, list);
  }

  const main = doc.createElement("main");
  for (const domain of questionSet.domains) {
    const questions = byDomain.get(domain.id) ?? [];
    if (questions.length === 0) continue;
    const section = doc.createElement("section");
    section.className = "domain";
    section.append(createTextElement(doc, "h2", domain.title));

    for (const question of questions) {
      const choices = optionsSummary(question);
      const answer = formatAnswerLabel(question, answers[question.id]);
      const article = doc.createElement("article");
      article.className = "question";
      article.append(createTextElement(doc, "h3", question.text));
      const answerTypeLine = translate(choices ? "printChoices" : "printAnswer", { type: ANSWER_TYPE_LABELS[question.answerType], choices });
      article.append(createTextElement(doc, "p", answerTypeLine, "meta"));
      if (question.conditionalOn) {
        article.append(createTextElement(doc, "p", translate("printCondition", { note: question.conditionalOn.note }), "meta"));
      }
      article.append(createTextElement(doc, "p", translate("printEvidence", { evidence: question.evidenceExpected }), "meta"));
      article.append(createTextElement(doc, "div", answer || "\u00A0", "answer"));
      section.append(article);
    }

    main.append(section);
  }

  const footer = doc.createElement("footer");
  footer.append(
    createTextElement(doc, "p", questionSet.sourceNote),
    createTextElement(doc, "p", questionSet.licenceNote),
  );

  doc.body.append(header, main, footer);
}

/** Builds a standalone, print-friendly HTML document by serializing a DOM-built document. */
export function buildPrintableQuestionnaireHtml(
  vendor: Pick<Vendor, "name">,
  questionSet: VendorReviewQuestionsResponse,
  answers: Readonly<QuestionnaireAnswers>,
  exportedOn: string,
  logoData?: string | null,
): string {
  const doc = document.implementation.createHTMLDocument("");
  populatePrintableQuestionnaireDocument(doc, vendor, questionSet, answers, exportedOn, logoData);
  return `<!doctype html>\n${doc.documentElement.outerHTML}`;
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
 * Opens a standalone printable questionnaire tab built with DOM nodes and triggers the browser print dialog.
 * Falls back to downloading the standalone printable HTML file when pop-ups are blocked. The tab loads the logo
 * from the app (`logo.path`, such as `logoSource(brand)`); the downloaded file carries it inside (`logo.data`).
 */
export function printQuestionnaireDocument(
  vendor: Pick<Vendor, "name">,
  questionSet: VendorReviewQuestionsResponse,
  answers: Readonly<QuestionnaireAnswers>,
  exportedOn: string,
  fallbackFileName: string,
  logo?: { path?: string; data?: string | null },
): "printed" | "downloaded" {
  const popup = window.open("", "_blank");
  if (!popup) {
    const html = buildPrintableQuestionnaireHtml(vendor, questionSet, answers, exportedOn, logo?.data);
    downloadTextFile(html, fallbackFileName, "text/html;charset=utf-8");
    return "downloaded";
  }
  try {
    popup.opener = null;
  } catch {
    // Some browsers disallow mutating opener on newly opened windows.
  }
  // The new tab has no address of its own, so the logo's is written in full.
  const logoAddress = logo?.path ? new URL(logo.path, window.location.origin).href : undefined;
  populatePrintableQuestionnaireDocument(popup.document, vendor, questionSet, answers, exportedOn, logoAddress);
  popup.focus();
  // A logo is drawn before the print dialog opens, or it would print as an empty box.
  const image = popup.document.querySelector<HTMLImageElement>("img.logo");
  if (image) {
    void image.decode().catch(() => image.remove()).finally(() => popup.print());
  } else {
    popup.print();
  }
  return "printed";
}
