/**
 * How long a download's object URL stays alive after the click. Safari reads the file only once the person allows
 * downloads from the site, and a URL withdrawn before that leaves them without the file.
 */
export const OBJECT_URL_REVOKE_DELAY_MS = 40_000;

/** Hands a blob to the browser as a downloaded file named `filename`. */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
  }
}

/** UTF-8 byte order mark: without it Excel on Windows garbles names outside ASCII. */
const CSV_BOM = "\uFEFF";

/** Hands CSV text to the browser as a downloaded file that spreadsheet programs read as UTF-8. */
export function saveCsv(csv: string, filename: string): void {
  saveBlob(new Blob([CSV_BOM, csv], { type: "text/csv;charset=utf-8" }), filename);
}

/** A spreadsheet expects a semicolon between cells where the comma is the decimal mark. The server's imports read both. */
export function spreadsheetDelimiter(): "," | ";" {
  const decimal = new Intl.NumberFormat(navigator.language).formatToParts(0.5).find((part) => part.type === "decimal");
  return decimal?.value === "," ? ";" : ",";
}

function csvCell(value: string): string {
  return /[",;\r\n]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

/** Saves a CSV template to fill in, separated the way the reader's spreadsheet program opens as columns. */
export function saveCsvTemplate(rows: readonly (readonly string[])[], filename: string): void {
  const separator = spreadsheetDelimiter();
  saveCsv(rows.map((row) => `${row.map(csvCell).join(separator)}\r\n`).join(""), filename);
}

/** The file name a download response states in its Content-Disposition header, or `fallback`. */
export function parseFilename(contentDisposition: string | null, fallback: string): string {
  if (!contentDisposition) return fallback;
  const quoted = /filename="([^"]+)"/.exec(contentDisposition);
  if (quoted?.[1]) return quoted[1];
  const bare = /filename=([^;\s]+)/.exec(contentDisposition);
  if (bare?.[1]) return bare[1];
  return fallback;
}
