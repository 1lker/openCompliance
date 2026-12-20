import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { translate as commonText } from "../../i18n/common";
import { formatCount, formatDate } from "../format";
import { Notice } from "../states/Notice";
import {
  MAX_SHEET_COLUMNS,
  MAX_SHEET_ROWS,
  readPresentation,
  readWordDocument,
  readWorkbook,
  type DocumentBlock,
  type Sheet,
  type SheetCell,
} from "./officeFiles";
import type { PDFDocumentProxy } from "./pdfDocument";
import "./file-preview.css";

/**
 * In-app preview of an uploaded file (DESIGN.md "File preview"): the reader sees the file itself, not only its name,
 * before relying on it as evidence. `summary` is the glance a record panel shows (the first page, the first rows, the
 * first lines) and `full` is the whole file in the full-screen preview. Every format renders as canvas, image, video
 * or plain text: an uploaded file never becomes markup or a frame of the app's origin.
 */
export type FilePreviewExtent = "summary" | "full";

export type PreviewKind = "pdf" | "image" | "video" | "text" | "csv" | "xlsx" | "docx" | "pptx";

const KIND_BY_MEDIA_TYPE: Record<string, PreviewKind> = {
  "application/pdf": "pdf",
  "image/png": "image",
  "image/jpeg": "image",
  "video/mp4": "video",
  "text/plain": "text",
  "text/csv": "csv",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
};

const KIND_BY_EXTENSION: Record<string, PreviewKind> = {
  pdf: "pdf",
  png: "image",
  jpg: "image",
  jpeg: "image",
  mp4: "video",
  txt: "text",
  csv: "csv",
  xlsx: "xlsx",
  docx: "docx",
  pptx: "pptx",
};

/** The short type name shown beside a file's name ("PDF", "Excel"), from its kind. */
const TYPE_LABEL_KEYS: Record<PreviewKind, string> = {
  pdf: "preview.type.pdf",
  image: "preview.type.image",
  video: "preview.type.video",
  text: "preview.type.text",
  csv: "preview.type.csv",
  xlsx: "preview.type.xlsx",
  docx: "preview.type.docx",
  pptx: "preview.type.pptx",
};

/** Rows of a sheet or CSV a summary shows. */
const SUMMARY_SHEET_ROWS = 12;
/** Columns of a sheet or CSV a summary shows. */
const SUMMARY_SHEET_COLUMNS = 8;
/** Lines of a text file a summary shows. */
const SUMMARY_TEXT_LINES = 24;
/** Paragraphs, headings and tables of a Word document a summary shows. */
const SUMMARY_DOCUMENT_BLOCKS = 10;
/** Slides of a presentation a summary shows. */
const SUMMARY_SLIDES = 2;
/** Lines of a text file the full preview shows; a longer log stays in the downloaded file. */
const FULL_TEXT_LINES = 20_000;
/** The most device pixels one PDF page canvas holds, so a poster-sized page cannot exhaust a phone's memory. */
const MAX_PAGE_CANVAS_PIXELS = 16_777_216;
/** How far outside the visible area a PDF page starts painting, so pages are ready as the reader scrolls. */
const PAGE_PAINT_MARGIN = "100% 0px";
/** The zoom steps of the full-screen preview, as a share of the column's width; 1 fits the page to the column. */
const ZOOM_STEPS = [0.5, 0.75, 1, 1.25, 1.5, 2, 3] as const;
const FIT_ZOOM_INDEX = 2;
/** A page's height over its width before PDF.js has measured it: an A4 portrait page. */
const DEFAULT_PAGE_RATIO = Math.SQRT2;

export function previewKind(contentType: string, fileName: string): PreviewKind | null {
  const mediaType = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  const byType = KIND_BY_MEDIA_TYPE[mediaType];
  if (byType) return byType;
  const extension = /\.([a-z0-9]+)$/i.exec(fileName)?.[1]?.toLowerCase() ?? "";
  return KIND_BY_EXTENSION[extension] ?? null;
}

/** "PDF", "Excel workbook", … for the file's kind, or null when the app does not preview it. */
export function previewTypeLabel(contentType: string, fileName: string): string | null {
  const kind = previewKind(contentType, fileName);
  return kind ? commonText(TYPE_LABEL_KEYS[kind]) : null;
}

function Caption({ children }: { children: ReactNode }) {
  return <Text color="secondary" type="supporting">{children}</Text>;
}

function CannotShow({ title }: { title: string }) {
  return <Notice status="info" title={title} description={commonText("preview.downloadToOpen")} />;
}

/**
 * Zoom for pages and pictures in the full-screen preview: a phone shows an A4 page at a third of its size, so the
 * reader enlarges it here and scrolls sideways inside the frame. The summary has no zoom; it opens the full screen.
 */
function Zoomable({ children }: { children: ReactNode }) {
  const [step, setStep] = useState<number>(FIT_ZOOM_INDEX);
  const frameRef = useRef<HTMLDivElement>(null);
  const zoom = ZOOM_STEPS[step] ?? 1;
  useEffect(() => {
    frameRef.current?.style.setProperty("--oc-preview-zoom", String(zoom));
  }, [zoom]);
  return (
    <div className="oc-file-preview-stack">
      <div className="oc-file-preview-zoom-bar" role="group" aria-label={commonText("preview.zoom")}>
        <IconButton
          label={commonText("preview.zoomOut")}
          variant="ghost"
          icon={<Icon icon="oc:zoomOut" size="sm" color="inherit" />}
          isDisabled={step === 0}
          onClick={() => setStep((current) => Math.max(0, current - 1))}
        />
        <Text color="secondary" type="supporting" aria-live="polite">{`${Math.round(zoom * 100)}%`}</Text>
        <IconButton
          label={commonText("preview.zoomIn")}
          variant="ghost"
          icon={<Icon icon="oc:zoomIn" size="sm" color="inherit" />}
          isDisabled={step === ZOOM_STEPS.length - 1}
          onClick={() => setStep((current) => Math.min(ZOOM_STEPS.length - 1, current + 1))}
        />
      </div>
      <div className="oc-file-preview-zoom" ref={frameRef} tabIndex={0} role="region" aria-label={commonText("preview.zoomedContent")}>
        <div className="oc-file-preview-zoom-content">{children}</div>
      </div>
    </div>
  );
}

function PdfPage({ document, number, total, extent }: {
  document: PDFDocumentProxy;
  number: number;
  total: number;
  extent: FilePreviewExtent;
}) {
  const frameRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [ratio, setRatio] = useState(DEFAULT_PAGE_RATIO);
  // The page keeps its height before it paints, so the pages under it do not jump as it renders.
  useEffect(() => {
    frameRef.current?.style.setProperty("--oc-page-ratio", String(ratio));
  }, [ratio]);
  const [isNear, setIsNear] = useState(extent === "summary" || number === 1);
  const [width, setWidth] = useState(0);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const frame = frameRef.current;
    if (!frame || isNear || typeof IntersectionObserver === "undefined") {
      if (!isNear) setIsNear(true);
      return;
    }
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        setIsNear(true);
        observer.disconnect();
      }
    }, { rootMargin: PAGE_PAINT_MARGIN });
    observer.observe(frame);
    return () => observer.disconnect();
  }, [isNear]);

  useEffect(() => {
    const frame = frameRef.current;
    if (!frame) return;
    const measure = () => setWidth(Math.round(frame.clientWidth));
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(frame);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!isNear || !canvas || width === 0) return;
    let cancelled = false;
    let task: { cancel: () => void; promise: Promise<void> } | null = null;
    void document.getPage(number).then((page) => {
      if (cancelled) return;
      const base = page.getViewport({ scale: 1 });
      setRatio(base.height / base.width);
      const wanted = (width * (window.devicePixelRatio || 1)) / base.width;
      const area = base.width * base.height * wanted * wanted;
      const scale = area > MAX_PAGE_CANVAS_PIXELS ? Math.sqrt(MAX_PAGE_CANVAS_PIXELS / (base.width * base.height)) : wanted;
      const viewport = page.getViewport({ scale });
      canvas.width = Math.floor(viewport.width);
      canvas.height = Math.floor(viewport.height);
      task = page.render({ canvas, viewport });
      return task.promise;
    }).catch((error: unknown) => {
      if (!cancelled && !(error instanceof Error && error.name === "RenderingCancelledException")) setFailed(true);
    });
    return () => {
      cancelled = true;
      task?.cancel();
    };
  }, [document, number, isNear, width]);

  const label = commonText("preview.pageOf", { page: formatCount(number), total: formatCount(total) });
  return (
    <figure className="oc-file-preview-page" ref={frameRef}>
      {failed
        ? <CannotShow title={commonText("preview.pageFailed", { page: formatCount(number) })} />
        : <canvas ref={canvasRef} role="img" aria-label={label} />}
      {extent === "full" && <figcaption><Caption>{label}</Caption></figcaption>}
    </figure>
  );
}

function PdfPreview({ bytes, extent }: { bytes: ArrayBuffer; extent: FilePreviewExtent }) {
  const [state, setState] = useState<
    { kind: "loading" } | { kind: "ready"; document: PDFDocumentProxy } | { kind: "locked" } | { kind: "failed" }
  >({ kind: "loading" });

  useEffect(() => {
    let cancelled = false;
    let destroy: (() => Promise<void>) | null = null;
    setState({ kind: "loading" });
    import("./pdfDocument")
      .then(({ openPdf }) => {
        const opened = openPdf(bytes);
        destroy = opened.destroy;
        return opened.promise;
      })
      .then((document) => { if (!cancelled) setState({ kind: "ready", document }); })
      .catch((error: unknown) => {
        if (cancelled) return;
        setState(error instanceof Error && error.name === "PasswordException" ? { kind: "locked" } : { kind: "failed" });
      });
    return () => {
      cancelled = true;
      void destroy?.();
    };
  }, [bytes]);

  if (state.kind === "loading") return <PreviewPending />;
  if (state.kind === "locked") return <CannotShow title={commonText("preview.passwordProtected")} />;
  if (state.kind === "failed") return <CannotShow title={commonText("preview.couldNotRead")} />;
  const total = state.document.numPages;
  const pages = extent === "summary" ? [1] : Array.from({ length: total }, (_, index) => index + 1);
  const pageList = (
    <div className="oc-file-preview-pages" data-extent={extent}>
      {pages.map((page) => (
        <PdfPage key={page} document={state.document} number={page} total={total} extent={extent} />
      ))}
      {extent === "summary" && (
        <Caption>{commonText("preview.pageOf", { page: formatCount(1), total: formatCount(total) })}</Caption>
      )}
    </div>
  );
  return extent === "full" ? <Zoomable>{pageList}</Zoomable> : pageList;
}

function useObjectUrl(bytes: ArrayBuffer, type: string): string | null {
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    const next = URL.createObjectURL(new Blob([bytes], { type }));
    setUrl(next);
    return () => URL.revokeObjectURL(next);
  }, [bytes, type]);
  return url;
}

function ImagePreview({ bytes, contentType, fileName, extent }: {
  bytes: ArrayBuffer;
  contentType: string;
  fileName: string;
  extent: FilePreviewExtent;
}) {
  const url = useObjectUrl(bytes, contentType);
  const [failed, setFailed] = useState(false);
  if (failed) return <CannotShow title={commonText("preview.couldNotRead")} />;
  if (!url) return <PreviewPending />;
  const image = (
    <div className="oc-file-preview-media" data-extent={extent}>
      <img src={url} alt={fileName} onError={() => setFailed(true)} />
    </div>
  );
  return extent === "full" ? <Zoomable>{image}</Zoomable> : image;
}

function VideoPreview({ bytes, fileName, extent }: { bytes: ArrayBuffer; fileName: string; extent: FilePreviewExtent }) {
  const url = useObjectUrl(bytes, "video/mp4");
  const [failed, setFailed] = useState(false);
  if (failed) return <CannotShow title={commonText("preview.couldNotPlay")} />;
  return url ? (
    <div className="oc-file-preview-media" data-extent={extent}>
      <video src={url} controls preload="metadata" aria-label={fileName} onError={() => setFailed(true)} />
    </div>
  ) : <PreviewPending />;
}

function decodeText(bytes: ArrayBuffer): string {
  return new TextDecoder("utf-8").decode(bytes).replace(/^\uFEFF/, "");
}

function TextPreview({ bytes, extent }: { bytes: ArrayBuffer; extent: FilePreviewExtent }) {
  const lines = useMemo(() => decodeText(bytes).split(/\r\n|\r|\n/), [bytes]);
  const limit = extent === "summary" ? SUMMARY_TEXT_LINES : FULL_TEXT_LINES;
  const shown = lines.slice(0, limit);
  return (
    <div className="oc-file-preview-stack">
      <pre className="oc-file-preview-text" data-extent={extent} tabIndex={0}>{shown.join("\n")}</pre>
      {lines.length > limit && (
        <Caption>{commonText("preview.linesOf", { shown: formatCount(shown.length), total: formatCount(lines.length) })}</Caption>
      )}
    </div>
  );
}

/** Splits CSV text (RFC 4180: quoted fields, doubled quotes, line breaks inside quotes) into rows of cells. */
function parseCsv(text: string, maxRows: number): { rows: string[][]; isCut: boolean } {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quoted) {
      if (char === "\"" && text[index + 1] === "\"") {
        field += "\"";
        index += 1;
      } else if (char === "\"") quoted = false;
      else field += char;
      continue;
    }
    if (char === "\"" && field === "") quoted = true;
    else if (char === ",") {
      row.push(field);
      field = "";
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && text[index + 1] === "\n") index += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      if (rows.length >= maxRows) return { rows, isCut: index < text.length - 1 };
    } else field += char;
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return { rows, isCut: false };
}

function columnName(index: number): string {
  let name = "";
  for (let rest = index + 1; rest > 0; rest = Math.floor((rest - 1) / 26)) {
    name = String.fromCharCode(65 + ((rest - 1) % 26)) + name;
  }
  return name;
}

function SheetTable({ rows, label, extent, isCut }: {
  rows: SheetCell[][];
  label: string;
  extent: FilePreviewExtent;
  isCut: boolean;
}) {
  const rowLimit = extent === "summary" ? SUMMARY_SHEET_ROWS : MAX_SHEET_ROWS;
  const columnLimit = extent === "summary" ? SUMMARY_SHEET_COLUMNS : MAX_SHEET_COLUMNS;
  const totalColumns = rows.reduce((widest, row) => Math.max(widest, row.length), 0);
  const width = Math.min(totalColumns, columnLimit);
  const shown = rows.slice(0, rowLimit);
  if (shown.length === 0 || width === 0) return <Caption>{commonText("preview.emptySheet")}</Caption>;
  const isShortened = rows.length > shown.length || totalColumns > width;
  return (
    <div className="oc-file-preview-stack">
      <div className="oc-file-preview-sheet" role="region" aria-label={label} tabIndex={0}>
        <table>
          <thead>
            <tr>
              <td aria-hidden="true" />
              {Array.from({ length: width }, (_, index) => <th key={index} scope="col">{columnName(index)}</th>)}
            </tr>
          </thead>
          <tbody>
            {shown.map((row, rowIndex) => (
              <tr key={rowIndex}>
                <th scope="row">{formatCount(rowIndex + 1)}</th>
                {Array.from({ length: width }, (_, index) => {
                  const cell = row[index];
                  return <td key={index} data-kind={cell?.kind}>{cell?.text ?? ""}</td>;
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {isShortened && (
        <Caption>
          {commonText("preview.shownOf", {
            rows: formatCount(shown.length),
            totalRows: formatCount(rows.length),
            columns: formatCount(width),
            totalColumns: formatCount(totalColumns),
          })}
        </Caption>
      )}
      {isCut && <Caption>{commonText("preview.sheetCut", { rows: formatCount(MAX_SHEET_ROWS), columns: formatCount(MAX_SHEET_COLUMNS) })}</Caption>}
    </div>
  );
}

function CsvPreview({ bytes, fileName, extent }: { bytes: ArrayBuffer; fileName: string; extent: FilePreviewExtent }) {
  const sheet = useMemo(() => {
    const { rows, isCut } = parseCsv(decodeText(bytes), MAX_SHEET_ROWS);
    return {
      rows: rows.map((row) => row.slice(0, MAX_SHEET_COLUMNS + 1).map((text): SheetCell => ({ text, kind: "text" }))),
      isCut,
    };
  }, [bytes]);
  return <SheetTable rows={sheet.rows} label={fileName} extent={extent} isCut={sheet.isCut} />;
}

type Parsed<T> = { kind: "ready"; value: T } | { kind: "failed" };

function useParsed<T>(bytes: ArrayBuffer, read: (bytes: ArrayBuffer) => T): Parsed<T> {
  return useMemo(() => {
    try {
      return { kind: "ready", value: read(bytes) };
    } catch {
      return { kind: "failed" };
    }
  }, [bytes, read]);
}

function readWorkbookForInterface(bytes: ArrayBuffer) {
  return readWorkbook(bytes, (calendarDate) => formatDate(calendarDate));
}

function WorkbookPreview({ bytes, extent }: { bytes: ArrayBuffer; extent: FilePreviewExtent }) {
  const parsed = useParsed(bytes, readWorkbookForInterface);
  const [sheetIndex, setSheetIndex] = useState(0);
  const selectorId = useId();
  if (parsed.kind === "failed") return <CannotShow title={commonText("preview.couldNotRead")} />;
  const { sheets } = parsed.value;
  const current: Sheet = sheets[Math.min(sheetIndex, sheets.length - 1)] ?? { name: "", rows: [], isCut: false };
  const sheetLabel = commonText("preview.sheet", { name: current.name });
  return (
    <div className="oc-file-preview-stack">
      {sheets.length > 1 && (extent === "full" ? (
        <div className="oc-file-preview-sheet-picker">
          <Selector
            id={selectorId}
            label={commonText("preview.sheetPicker")}
            value={String(sheetIndex)}
            onChange={(next) => setSheetIndex(Number(next ?? 0))}
            options={sheets.map((sheet, index) => ({ value: String(index), label: sheet.name || columnName(index) }))}
          />
        </div>
      ) : (
        <Caption>{commonText("preview.sheetOf", { name: current.name, total: formatCount(sheets.length) })}</Caption>
      ))}
      <SheetTable rows={current.rows} label={sheetLabel} extent={extent} isCut={current.isCut} />
    </div>
  );
}

function Block({ block }: { block: DocumentBlock }) {
  if (block.kind === "heading") {
    return <p className="oc-file-preview-heading" data-level={block.level}>{block.text}</p>;
  }
  if (block.kind === "paragraph") {
    return <p className="oc-file-preview-paragraph" data-list-item={block.isListItem || undefined}>{block.text}</p>;
  }
  const width = block.rows.reduce((widest, row) => Math.max(widest, row.length), 0);
  return (
    <div className="oc-file-preview-sheet" data-document-table="true">
      <table>
        <tbody>
          {block.rows.map((row, rowIndex) => (
            <tr key={rowIndex}>
              {Array.from({ length: width }, (_, index) => <td key={index}>{row[index] ?? ""}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function WordPreview({ bytes, extent }: { bytes: ArrayBuffer; extent: FilePreviewExtent }) {
  const parsed = useParsed(bytes, readWordDocument);
  if (parsed.kind === "failed") return <CannotShow title={commonText("preview.couldNotRead")} />;
  const { blocks } = parsed.value;
  if (blocks.length === 0) return <Caption>{commonText("preview.noText")}</Caption>;
  const shown = extent === "summary" ? blocks.slice(0, SUMMARY_DOCUMENT_BLOCKS) : blocks;
  return (
    <div className="oc-file-preview-stack">
      <article className="oc-file-preview-document" data-extent={extent}>
        {shown.map((block, index) => <Block key={index} block={block} />)}
      </article>
      <Caption>{commonText("preview.textOnly")}</Caption>
    </div>
  );
}

function SlidesPreview({ bytes, extent }: { bytes: ArrayBuffer; extent: FilePreviewExtent }) {
  const parsed = useParsed(bytes, readPresentation);
  if (parsed.kind === "failed") return <CannotShow title={commonText("preview.couldNotRead")} />;
  const { slides } = parsed.value;
  if (slides.length === 0) return <Caption>{commonText("preview.noText")}</Caption>;
  const shown = extent === "summary" ? slides.slice(0, SUMMARY_SLIDES) : slides;
  return (
    <div className="oc-file-preview-stack">
      <ol className="oc-file-preview-slides">
        {shown.map((slide, index) => (
          <li key={index} className="oc-file-preview-slide">
            <Caption>{commonText("preview.slideOf", { slide: formatCount(index + 1), total: formatCount(slides.length) })}</Caption>
            {slide.paragraphs.length === 0
              ? <Caption>{commonText("preview.noText")}</Caption>
              : slide.paragraphs.map((paragraph, line) => (
                <p key={line} className={line === 0 ? "oc-file-preview-heading" : "oc-file-preview-paragraph"} data-level={line === 0 ? 3 : undefined}>
                  {paragraph}
                </p>
              ))}
          </li>
        ))}
      </ol>
      <Caption>{commonText("preview.textOnly")}</Caption>
    </div>
  );
}

/** The placeholder a preview shows while its file loads or its reader starts: a blank page of the preview's frame. */
export function PreviewPending({ label = commonText("preview.loading") }: { label?: string }) {
  return (
    <div className="oc-file-preview-pending oc-skeleton-pulse" role="status" aria-busy="true" aria-label={label} />
  );
}

/** Shown in place of a preview when the file's type is one the app does not open. */
export function PreviewUnsupported() {
  return <CannotShow title={commonText("preview.unsupported")} />;
}

export function FilePreview({ bytes, contentType, fileName, extent }: {
  bytes: ArrayBuffer;
  contentType: string;
  fileName: string;
  extent: FilePreviewExtent;
}) {
  return <FileContent bytes={bytes} contentType={contentType} fileName={fileName} extent={extent} />;
}

/** The column the full-screen preview reads in, for its loading and failure states as well as the file. */
export function FilePreviewColumn({ children }: { children: ReactNode }) {
  return <div className="oc-file-preview-full">{children}</div>;
}

function FileContent({ bytes, contentType, fileName, extent }: {
  bytes: ArrayBuffer;
  contentType: string;
  fileName: string;
  extent: FilePreviewExtent;
}) {
  const kind = previewKind(contentType, fileName);
  switch (kind) {
    case "pdf": return <PdfPreview bytes={bytes} extent={extent} />;
    case "image": return <ImagePreview bytes={bytes} contentType={contentType} fileName={fileName} extent={extent} />;
    case "video": return <VideoPreview bytes={bytes} fileName={fileName} extent={extent} />;
    case "text": return <TextPreview bytes={bytes} extent={extent} />;
    case "csv": return <CsvPreview bytes={bytes} fileName={fileName} extent={extent} />;
    case "xlsx": return <WorkbookPreview bytes={bytes} extent={extent} />;
    case "docx": return <WordPreview bytes={bytes} extent={extent} />;
    case "pptx": return <SlidesPreview bytes={bytes} extent={extent} />;
    default: return <PreviewUnsupported />;
  }
}
