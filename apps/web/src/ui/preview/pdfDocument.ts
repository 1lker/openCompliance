import { GlobalWorkerOptions, getDocument, version, type PDFDocumentProxy } from "pdfjs-dist/legacy/build/pdf.mjs";
import workerUrl from "pdfjs-dist/legacy/build/pdf.worker.min.mjs?url";

/**
 * PDF.js, loaded only when a PDF is previewed or its text is imported (this module is imported lazily). It parses the file in its own worker
 * and paints each page onto a canvas: the bytes never become a document of the app's origin, no script in the PDF
 * runs, and nothing loads from another origin. The fonts, character maps, image decoders and colour profiles PDF.js fetches by itself
 * are served from the app's own `/assets` (the `pdfjs-resources` plugin in `vite.config.ts` copies them there under
 * the library's version, so a newer PDF.js never reads an older cached copy). It is PDF.js's own build for older
 * browsers: the default one calls functions that browsers of a few months ago lack, and there no PDF opened.
 */
GlobalWorkerOptions.workerSrc = workerUrl;

/** Where the build puts PDF.js's own resource files; must match `pdfjsResourceBase` in `vite.config.ts`. */
const RESOURCE_BASE = `/assets/pdfjs-${version}/`;

export type { PDFDocumentProxy };

/**
 * Opens a PDF from bytes the caller keeps: PDF.js takes its own copy, since it hands the buffer to its worker. A page
 * that is damaged in part shows what can be read of it. `isForText` asks for an error there instead, and for what the
 * fonts say about their letters.
 */
export function openPdf(bytes: ArrayBuffer, { isForText = false } = {}): { promise: Promise<PDFDocumentProxy>; destroy: () => Promise<void> } {
  const task = getDocument({
    data: new Uint8Array(bytes.slice(0)),
    cMapUrl: `${RESOURCE_BASE}cmaps/`,
    standardFontDataUrl: `${RESOURCE_BASE}standard_fonts/`,
    // The content security policy does not let the page compile WebAssembly, so PDF.js uses its JavaScript decoders,
    // which it loads from `wasmUrl` too.
    useWasm: false,
    wasmUrl: `${RESOURCE_BASE}wasm/`,
    iccUrl: `${RESOURCE_BASE}iccs/`,
    enableXfa: false,
    stopAtErrors: isForText,
    fontExtraProperties: isForText,
  });
  return { promise: task.promise, destroy: () => task.destroy() };
}
