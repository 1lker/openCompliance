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
function saveCsv(csv: string, filename: string): void {
  saveBlob(new Blob([CSV_BOM, csv], { type: "text/csv;charset=utf-8" }), filename);
}

/** A spreadsheet expects a semicolon between cells where the comma is the decimal mark. The server's imports read both. */
export function spreadsheetDelimiter(): "," | ";" {
  const decimal = new Intl.NumberFormat(navigator.language).formatToParts(0.5).find((part) => part.type === "decimal");
  return decimal?.value === "," ? ";" : ",";
}

/** The `separator` a CSV export of the server takes, for the reader's spreadsheet program. */
export function csvSeparator(): "comma" | "semicolon" {
  return spreadsheetDelimiter() === ";" ? "semicolon" : "comma";
}

const startsFormula = (text: string) => /^[=+\-@]/.test(text.trimStart()) && !/^-\d+$/.test(text);
const withoutApostrophes = (text: string) => text.replace(/^'+/, "");

/**
 * The cell with a `'` before each part a spreadsheet could read as a formula, also when it splits the file at another
 * separator than the file uses. An apostrophe typed before a formula sign gets another one, because an import takes one
 * off. The server's `csv_export::write_row` follows the same rule.
 */
export function csvSafeCell(value: string): string {
  // Every second piece is a mark that can end a cell.
  const pieces = value.split(/([,;\t\r\n])/);
  const inner = pieces.map((piece, index) => {
    if (index === 0 || index % 2 === 1) return piece;
    const bare = withoutApostrophes(piece).replace(/^["\s]+/, "");
    const isLast = index === pieces.length - 1;
    return startsFormula(withoutApostrophes(bare)) || (!isLast && bare.startsWith("-")) ? `'${piece}` : piece;
  }).join("");
  const start = withoutApostrophes(inner);
  return /^[\t\r\n]/.test(start) || startsFormula(start) ? `'${inner}` : inner;
}

function csvCell(value: string): string {
  const safe = csvSafeCell(value);
  return /[",;\t\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

/** Saves rows as a CSV file, separated the way the reader's spreadsheet program opens as columns. */
export function saveCsvRows(rows: readonly (readonly string[])[], filename: string): void {
  const separator = spreadsheetDelimiter();
  saveCsv(rows.map((row) => `${row.map(csvCell).join(separator)}\r\n`).join(""), filename);
}

/** The file name a download response states in its Content-Disposition header, or `fallback`. */
export function parseFilename(contentDisposition: string | null, fallback: string): string {
  if (!contentDisposition) return fallback;
  // The full name, where the server sends one; the plain one has "_" for every letter outside ASCII.
  const encoded = /filename\*=UTF-8''([^;\s]+)/i.exec(contentDisposition);
  if (encoded?.[1]) {
    try {
      return decodeURIComponent(encoded[1]);
    } catch {
      // Not the encoding it says; the plain name stands beside it.
    }
  }
  const quoted = /filename="([^"]+)"/.exec(contentDisposition);
  if (quoted?.[1]) return quoted[1];
  const bare = /filename=([^;\s]+)/.exec(contentDisposition);
  if (bare?.[1]) return bare[1];
  return fallback;
}
