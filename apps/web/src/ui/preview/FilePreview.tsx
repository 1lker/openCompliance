import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { createContext, useContext, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { translate as commonText } from "../../i18n/common";
import { formatCount, formatDate } from "../format";
import { InlineFacts } from "../layout/InlineFacts";
import { Notice } from "../states/Notice";
import {
  MAX_SHEET_COLUMNS,
  MAX_SHEET_ROWS,
  TooLargeToPreviewError,
  openWorkbook,
  readPresentation,
  readWordDocument,
  type DocumentBlock,
  type OpenedWorkbook,
  type Sheet,
  type SheetCell,
} from "./officeFiles";
import type { PDFDocumentProxy } from "./pdfDocument";
import "./file-preview.css";

/**
 * In-app preview of an uploaded file (DESIGN.md "File preview"): the reader sees the file itself, not only its name,
 * before relying on it as evidence. `summary` is the glance a record panel shows (the first page, the first rows, the
 * first lines) and `full` is the whole file in the full-screen preview. Every format renders as canvas, image
 * or plain text: an uploaded file never becomes markup or a frame of the app's origin.
 */
export type FilePreviewExtent = "summary" | "full";
export type FilePreviewOpener = SummaryOpener;

export type PreviewKind = "pdf" | "image" | "text" | "csv" | "xlsx" | "docx" | "pptx";

const KIND_BY_MEDIA_TYPE: Record<string, PreviewKind> = {
  "application/pdf": "pdf",
  "image/png": "image",
  "image/jpeg": "image",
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
/**
 * The most device pixels one PDF page canvas holds (32 MB of pixels), so a poster-sized page or a page at 300% zoom
 * cannot exhaust a phone's canvas memory; past it the page paints at a lower resolution.
 */
const MAX_PAGE_CANVAS_PIXELS = 8_388_608;
/** How far outside the visible area a PDF page starts painting, so pages are ready as the reader scrolls. */
const PAGE_PAINT_MARGIN = "100% 0px";
/**
 * How far outside the visible area a painted PDF page lets its pixels go. A 300-page PDF keeps only the pages near the
 * reader in memory; one scrolled back to paints again.
 */
const PAGE_RELEASE_MARGIN = "300% 0px";
/** The most bytes of a text or CSV file the summary reads: a glance needs the start of the file only. */
const SUMMARY_TEXT_BYTES = 64 * 1024;
/** The most bytes of a text or CSV file the full preview reads; a longer log stays in the downloaded file. */
const FULL_TEXT_BYTES = 8 * 1024 * 1024;
/** The zoom steps of the full-screen preview, as a share of the column's width; 1 fits the page to the column. */
const ZOOM_STEPS = [0.5, 0.75, 1, 1.25, 1.5, 2, 3] as const;
const FIT_ZOOM_INDEX = 2;
/** The sharpest a page paints: past 2 device pixels per CSS pixel the eye sees no difference and memory triples. */
const MAX_DEVICE_PIXEL_RATIO = 2;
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

/**
 * How a summary opens the whole file: the stage's corner button (`label`, named for screen readers by
 * `accessibleLabel`) and a click anywhere on the file call `onOpen`.
 */
type SummaryOpener = { onOpen: () => void; label: string; accessibleLabel: string };
const SummaryOpenerContext = createContext<SummaryOpener | null>(null);

/**
 * The frame a summary shows the file in: a tinted stage of fixed greatest height, so a tall page or a long sheet never
 * pushes the record's versions and details out of reach. What does not fit fades out at the bottom. The open button
 * sits in the stage's bottom corner and shows while the pointer is over the file or the button has keyboard focus
 * (always on a touch screen, which has no hover); a click anywhere else on the file opens the same full screen.
 */
function Stage({ children }: { children: ReactNode }) {
  const opener = useContext(SummaryOpenerContext);
  const stageRef = useRef<HTMLDivElement>(null);
  const contentRef = useRef<HTMLDivElement>(null);
  const [isClipped, setIsClipped] = useState(false);
  useEffect(() => {
    const stage = stageRef.current;
    const content = contentRef.current;
    if (!stage || !content) return;
    const measure = () => setIsClipped(content.scrollHeight > stage.clientHeight + 1);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(stage);
    observer.observe(content);
    return () => observer.disconnect();
  }, []);
  return (
    <div className="oc-file-preview-stage" ref={stageRef} data-clipped={isClipped || undefined} data-opens={opener ? true : undefined}>
      <div className="oc-file-preview-stage-content" ref={contentRef}>{children}</div>
      {opener && (
        <>
          <button
            type="button"
            className="oc-file-preview-stage-open"
            tabIndex={-1}
            aria-hidden="true"
            onClick={(event) => {
              // The dialog gives focus back to what had it when it opened: the visible open button, not this target.
              event.currentTarget.parentElement?.querySelector<HTMLElement>(".oc-file-preview-stage-action button")?.focus();
              opener.onOpen();
            }}
          />
          <div className="oc-file-preview-stage-action">
            <Button
              label={opener.label}
              aria-label={opener.accessibleLabel}
              variant="secondary"
              icon={<Icon icon="oc:fullScreen" size="sm" />}
              onClick={opener.onOpen}
            />
          </div>
        </>
      )}
    </div>
  );
}

/** Puts a summary's file on its stage; the full preview shows it as it is. */
function Framed({ extent, children }: { extent: FilePreviewExtent; children: ReactNode }) {
  return extent === "summary" ? <Stage>{children}</Stage> : <>{children}</>;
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

/**
 * The nearest ancestor that scrolls vertically, or null for the window. A box that only scrolls sideways (the zoom
 * frame) also computes `overflow-y: auto`, so it counts only when its content is taller than it.
 */
function scrollParent(element: Element): Element | null {
  for (let node = element.parentElement; node; node = node.parentElement) {
    if (/(auto|scroll)/.test(getComputedStyle(node).overflowY) && node.scrollHeight > node.clientHeight) return node;
  }
  return null;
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

  // A page paints as it comes near the visible area and lets its pixels go once it is far away again.
  useEffect(() => {
    const frame = frameRef.current;
    if (extent === "summary" || !frame || typeof IntersectionObserver === "undefined") {
      setIsNear(true);
      return;
    }
    // The margins widen the box the pages scroll in (the dialog's body), not the window, which would clip them.
    const root = scrollParent(frame);
    const paint = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) setIsNear(true);
    }, { root, rootMargin: PAGE_PAINT_MARGIN });
    const release = new IntersectionObserver((entries) => {
      if (entries.every((entry) => !entry.isIntersecting)) setIsNear(false);
    }, { root, rootMargin: PAGE_RELEASE_MARGIN });
    paint.observe(frame);
    release.observe(frame);
    return () => {
      paint.disconnect();
      release.disconnect();
    };
  }, [extent]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (isNear || !canvas) return;
    canvas.width = 0;
    canvas.height = 0;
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
      const wanted = (width * Math.min(window.devicePixelRatio || 1, MAX_DEVICE_PIXEL_RATIO)) / base.width;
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
        // The preview may have closed while PDF.js loaded; opening a document now would leave it and its worker behind.
        if (cancelled) return null;
        const opened = openPdf(bytes);
        destroy = opened.destroy;
        return opened.promise;
      })
      .then((document) => { if (document && !cancelled) setState({ kind: "ready", document }); })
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
    </div>
  );
  if (extent === "full") return <Zoomable>{pageList}</Zoomable>;
  return (
    <div className="oc-file-preview-stack">
      <Stage>{pageList}</Stage>
      <Caption>{commonText("preview.pageOf", { page: formatCount(1), total: formatCount(total) })}</Caption>
    </div>
  );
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
  return extent === "full" ? <Zoomable>{image}</Zoomable> : <Stage>{image}</Stage>;
}

/** Decodes the start of a text file, at most `limit` bytes, and says whether the file goes on past them. */
function decodeText(bytes: ArrayBuffer, limit: number): { text: string; isCut: boolean } {
  const isCut = bytes.byteLength > limit;
  const view = new Uint8Array(bytes, 0, Math.min(bytes.byteLength, limit));
  // `stream: true` leaves a character the cut splits undecoded instead of showing it as a replacement mark.
  return { text: new TextDecoder("utf-8").decode(view, { stream: isCut }).replace(/^\uFEFF/, ""), isCut };
}

function textLimit(extent: FilePreviewExtent): number {
  return extent === "summary" ? SUMMARY_TEXT_BYTES : FULL_TEXT_BYTES;
}

function TextPreview({ bytes, extent }: { bytes: ArrayBuffer; extent: FilePreviewExtent }) {
  const decoded = useMemo(() => decodeText(bytes, textLimit(extent)), [bytes, extent]);
  const lines = useMemo(() => decoded.text.split(/\r\n|\r|\n/), [decoded]);
  const limit = extent === "summary" ? SUMMARY_TEXT_LINES : FULL_TEXT_LINES;
  const shown = lines.slice(0, limit);
  return (
    <div className="oc-file-preview-stack">
      <Framed extent={extent}>
        <pre className="oc-file-preview-text" data-extent={extent} tabIndex={extent === "full" ? 0 : undefined}>{shown.join("\n")}</pre>
      </Framed>
      {decoded.isCut
        ? <Caption>{commonText("preview.startOnly")}</Caption>
        : lines.length > limit && (
          <Caption>{commonText("preview.linesOf", { shown: formatCount(shown.length), total: formatCount(lines.length) })}</Caption>
        )}
    </div>
  );
}

/** Separators a CSV file may use: Excel writes `;` where the decimal mark is a comma (Turkish, German, French …). */
const CSV_SEPARATORS = [",", ";", "\t"] as const;

/** The separator a CSV file uses: the one its first line holds most often outside quotes. */
function csvSeparator(text: string): string {
  const counts = new Map<string, number>();
  let quoted = false;
  for (const char of text) {
    if (char === "\"") quoted = !quoted;
    else if (!quoted && (char === "\n" || char === "\r")) break;
    else if (!quoted && (CSV_SEPARATORS as readonly string[]).includes(char)) counts.set(char, (counts.get(char) ?? 0) + 1);
  }
  let best: string = ",";
  for (const separator of CSV_SEPARATORS) {
    if ((counts.get(separator) ?? 0) > (counts.get(best) ?? 0)) best = separator;
  }
  return best;
}

/** Splits CSV text (RFC 4180: quoted fields, doubled quotes, line breaks inside quotes) into rows of cells. */
function parseCsv(text: string, maxRows: number): { rows: string[][]; isCut: boolean } {
  const separator = csvSeparator(text);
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
    else if (char === separator) {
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

/**
 * How a sheet's rows were cut before they reached the table: not at all, at the preview's row and column limits
 * (`limits`), or by bytes, so only the start of the file was read and its totals are unknown (`start`).
 */
type SheetCut = "none" | "limits" | "start";

function SheetTable({ rows, label, extent, cut }: {
  rows: SheetCell[][];
  label: string;
  extent: FilePreviewExtent;
  cut: SheetCut;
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
      <Framed extent={extent}>
        <div
          className="oc-file-preview-sheet"
          data-extent={extent}
          role="region"
          aria-label={label}
          tabIndex={extent === "full" ? 0 : undefined}
        >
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
      </Framed>
      {isShortened && cut !== "start" && (
        <Caption>
          {commonText("preview.shownOf", {
            rows: formatCount(shown.length),
            totalRows: formatCount(rows.length),
            columns: formatCount(width),
            totalColumns: formatCount(totalColumns),
          })}
        </Caption>
      )}
      {cut === "start" && <Caption>{commonText("preview.startOnly")}</Caption>}
      {cut === "limits" && <Caption>{commonText("preview.sheetCut", { rows: formatCount(MAX_SHEET_ROWS), columns: formatCount(MAX_SHEET_COLUMNS) })}</Caption>}
    </div>
  );
}

function CsvPreview({ bytes, fileName, extent }: { bytes: ArrayBuffer; fileName: string; extent: FilePreviewExtent }) {
  const sheet = useMemo(() => {
    const decoded = decodeText(bytes, textLimit(extent));
    // A read cut by bytes ends mid-file: its last row may be partial, and no total from it describes the file.
    const parsed = parseCsv(decoded.text, MAX_SHEET_ROWS);
    const rows = decoded.isCut && !parsed.isCut ? parsed.rows.slice(0, -1) : parsed.rows;
    const isWide = rows.some((row) => row.length > MAX_SHEET_COLUMNS);
    return {
      rows: rows.map((row) => row.slice(0, MAX_SHEET_COLUMNS).map((text): SheetCell => ({ text, kind: "text" }))),
      cut: parsed.isCut ? "limits" as const : decoded.isCut ? "start" as const : isWide ? "limits" as const : "none" as const,
    };
  }, [bytes, extent]);
  return <SheetTable rows={sheet.rows} label={fileName} extent={extent} cut={sheet.cut} />;
}

type Parsed<T> = { kind: "loading" } | { kind: "ready"; value: T } | { kind: "failed" } | { kind: "tooLarge" };

function attempt<T>(read: () => T): Parsed<T> {
  try {
    return { kind: "ready", value: read() };
  } catch (error) {
    return error instanceof TooLargeToPreviewError ? { kind: "tooLarge" } : { kind: "failed" };
  }
}

/**
 * Reads an Office file after the placeholder has painted, so opening a large workbook never freezes the panel before
 * anything shows. The read itself runs on the page's thread (`DOMParser` exists only there) and is capped in
 * `officeFiles.ts`.
 */
function useParsed<T>(bytes: ArrayBuffer, read: (bytes: ArrayBuffer) => T): Parsed<T> {
  const [parsed, setParsed] = useState<{ bytes: ArrayBuffer; result: Parsed<T> } | null>(null);
  useEffect(() => {
    const timer = window.setTimeout(() => setParsed({ bytes, result: attempt(() => read(bytes)) }), 0);
    return () => window.clearTimeout(timer);
  }, [bytes, read]);
  return parsed && parsed.bytes === bytes ? parsed.result : { kind: "loading" };
}

function NotParsed({ parsed }: { parsed: Parsed<unknown> }) {
  if (parsed.kind === "loading") return <PreviewPending />;
  return <CannotShow title={commonText(parsed.kind === "tooLarge" ? "preview.tooLarge" : "preview.couldNotRead")} />;
}

/** Workbooks already opened, by their bytes: the panel and the full screen share one, so a sheet is read once. */
const openedWorkbooks = new WeakMap<ArrayBuffer, OpenedWorkbook>();

function openWorkbookForInterface(bytes: ArrayBuffer): OpenedWorkbook {
  const known = openedWorkbooks.get(bytes);
  if (known) return known;
  const opened = openWorkbook(bytes, (calendarDate) => formatDate(calendarDate));
  openedWorkbooks.set(bytes, opened);
  return opened;
}

function WorkbookPreview({ bytes, extent }: { bytes: ArrayBuffer; extent: FilePreviewExtent }) {
  const parsed = useParsed(bytes, openWorkbookForInterface);
  const [sheetIndex, setSheetIndex] = useState(0);
  const selectorId = useId();
  const workbook = parsed.kind === "ready" ? parsed.value : null;
  const sheetCount = workbook?.sheetNames.length ?? 0;
  const index = Math.min(sheetIndex, Math.max(sheetCount - 1, 0));
  // Only the sheet on screen is read; switching sheets reads the next one.
  const sheet = useMemo(() => (workbook ? attempt(() => workbook.readSheet(index)) : null), [workbook, index]);
  if (!workbook) return <NotParsed parsed={parsed} />;
  if (!sheet || sheet.kind !== "ready") return <NotParsed parsed={sheet ?? { kind: "loading" }} />;
  const current: Sheet = sheet.value;
  const sheets = workbook.sheetNames;
  const sheetLabel = commonText("preview.sheet", { name: current.name });
  return (
    <div className="oc-file-preview-stack">
      {sheets.length > 1 && (extent === "full" ? (
        <div className="oc-file-preview-sheet-picker">
          <Selector
            id={selectorId}
            label={commonText("preview.sheetPicker")}
            value={String(index)}
            onChange={(next) => setSheetIndex(Number(next ?? 0))}
            options={sheets.map((name, position) => ({ value: String(position), label: name || columnName(position) }))}
          />
        </div>
      ) : (
        <Caption>{commonText("preview.sheetOf", { name: current.name, total: formatCount(sheets.length) })}</Caption>
      ))}
      <SheetTable rows={current.rows} label={sheetLabel} extent={extent} cut={current.isCut ? "limits" : "none"} />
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
  if (parsed.kind !== "ready") return <NotParsed parsed={parsed} />;
  const { blocks } = parsed.value;
  if (blocks.length === 0) return <Caption>{commonText("preview.noText")}</Caption>;
  const shown = extent === "summary" ? blocks.slice(0, SUMMARY_DOCUMENT_BLOCKS) : blocks;
  return (
    <div className="oc-file-preview-stack">
      <Framed extent={extent}>
        <article className="oc-file-preview-document" data-extent={extent}>
          {shown.map((block, index) => <Block key={index} block={block} />)}
        </article>
      </Framed>
      <Caption>{commonText("preview.textOnlyWord")}</Caption>
    </div>
  );
}

function SlidesPreview({ bytes, extent }: { bytes: ArrayBuffer; extent: FilePreviewExtent }) {
  const parsed = useParsed(bytes, readPresentation);
  if (parsed.kind !== "ready") return <NotParsed parsed={parsed} />;
  const { slides, total } = parsed.value;
  if (slides.length === 0) return <Caption>{commonText("preview.noText")}</Caption>;
  const shown = extent === "summary" ? slides.slice(0, SUMMARY_SLIDES) : slides;
  return (
    <div className="oc-file-preview-stack">
      <Framed extent={extent}>
        <ol className="oc-file-preview-slides">
          {shown.map((slide, index) => (
            <li key={index} className="oc-file-preview-slide">
              <Caption>{commonText("preview.slideOf", { slide: formatCount(index + 1), total: formatCount(total) })}</Caption>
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
      </Framed>
      {extent === "full" && slides.length < total && (
        <Caption>{commonText("preview.slidesCut", { shown: formatCount(slides.length), total: formatCount(total) })}</Caption>
      )}
      <Caption>{commonText("preview.textOnlySlides")}</Caption>
    </div>
  );
}

/**
 * Names the file a preview shows: its file name on its own line, in body text so a long name wraps instead of
 * shrinking, and its facts (type, version, …) under it.
 */
export function FileIdentity({ fileName, facts }: { fileName: string; facts: ReactNode[] }) {
  return (
    <div className="oc-file-preview-identity">
      <Text type="body" color="primary"><bdi>{fileName}</bdi></Text>
      <InlineFacts items={facts} />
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

/** `open`, for a summary, puts an open button on the file's stage and makes the whole file open the full screen. */
export function FilePreview({ bytes, contentType, fileName, extent, open }: {
  bytes: ArrayBuffer;
  contentType: string;
  fileName: string;
  extent: FilePreviewExtent;
  open?: SummaryOpener;
}) {
  const opener = open ?? null;
  return (
    <SummaryOpenerContext.Provider value={extent === "summary" ? opener : null}>
      <FileContent bytes={bytes} contentType={contentType} fileName={fileName} extent={extent} />
    </SummaryOpenerContext.Provider>
  );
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
    case "text": return <TextPreview bytes={bytes} extent={extent} />;
    case "csv": return <CsvPreview bytes={bytes} fileName={fileName} extent={extent} />;
    case "xlsx": return <WorkbookPreview bytes={bytes} extent={extent} />;
    case "docx": return <WordPreview bytes={bytes} extent={extent} />;
    case "pptx": return <SlidesPreview bytes={bytes} extent={extent} />;
    default: return <PreviewUnsupported />;
  }
}
