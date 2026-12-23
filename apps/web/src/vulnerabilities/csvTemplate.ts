import { formatInlineCount, translate } from "../i18n/securityOperations";
import { i18n } from "../i18n";
import { LINKED_ITEMS_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";

/**
 * CSV import column definitions and template builder derived directly from the API importer
 * (`apps/api/crates/controls/src/vulnerabilities/import.rs::map_header`).
 *
 * Each column has one name accepted directly by `map_header` (lowercased with spaces/hyphens
 * normalized to underscores), shared by the downloadable template and the import drawer.
 */
export interface VulnerabilityCsvColumn {
  /** Column header accepted directly by `map_header` and shown in the import drawer. */
  header: string;
  /** Whether the server rejects imports missing this column. */
  required: boolean;
  /** Valid example cell value for the template row (previews cleanly if uploaded directly). */
  example: string;
}

export const VULNERABILITY_CSV_COLUMNS: readonly VulnerabilityCsvColumn[] = [
  { header: "Title", required: true, get example() { return translate("vulnerabilities.exampleTitle"); } },
  { header: "Severity", required: true, example: "high" },
  { header: "Found date", required: true, example: "2026-12-01" },
  { header: "External key", required: false, example: "SCAN-001" },
  { header: "Description", required: false, get example() { return translate("vulnerabilities.exampleDescription"); } },
  { header: "Severity scale", required: false, example: "cvss_v3" },
  { header: "CVSS score", required: false, example: "7.5" },
  { header: "CVSS vector", required: false, example: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" },
  { header: "Affected scope", required: false, example: "" },
  { header: "Owner", required: false, example: "" },
  { header: "References", required: false, example: "CVE-2026-12345" },
];

export const REQUIRED_CSV_COLUMNS: readonly string[] = VULNERABILITY_CSV_COLUMNS
  .filter((column) => column.required)
  .map((column) => column.header);

export const OPTIONAL_CSV_COLUMNS: readonly string[] = VULNERABILITY_CSV_COLUMNS
  .filter((column) => !column.required)
  .map((column) => column.header);

// The preview API returns full messages instead of error codes. Match only known
// messages, retaining the original CSV field values and any unrecognized response.
const ROW_ERROR_KEYS = [
  "vulnerabilities.csvTitle",
  "vulnerabilities.csvDescription",
  "vulnerabilities.csvSeverity",
  "vulnerabilities.csvScale",
  "vulnerabilities.csvScore",
  "vulnerabilities.csvVector",
  "vulnerabilities.csvFutureDate",
  "vulnerabilities.csvDateFormat",
  "vulnerabilities.csvScope",
  "vulnerabilities.csvOwner",
  "vulnerabilities.csvOwnerNoAccess",
  "vulnerabilities.csvReferences",
  "vulnerabilities.csvExternalKey",
  "vulnerabilities.csvDuplicate",
];

export function importRowError(message: string): string {
  if (i18n.language === "en") return message;
  const value = /'([\s\S]*)'/.exec(message)?.[1] ?? "";
  const original = { lng: "en", titleMax: TITLE_MAX, textMax: TEXT_MAX, itemsMax: LINKED_ITEMS_MAX, value };
  const key = ROW_ERROR_KEYS.find((candidate) => translate(candidate, original) === message);
  if (!key) return message;
  return translate(key, {
    value,
    titleMax: formatInlineCount(TITLE_MAX),
    textMax: formatInlineCount(TEXT_MAX),
    itemsMax: formatInlineCount(LINKED_ITEMS_MAX),
  });
}

function escapeCsvCell(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

/** Builds a valid RFC 4180 CSV template with all 11 importer columns and one valid example row. */
export function buildVulnerabilityTemplateCsv(): string {
  const headerRow = VULNERABILITY_CSV_COLUMNS.map((column) => escapeCsvCell(column.header)).join(",");
  const exampleRow = VULNERABILITY_CSV_COLUMNS.map((column) => escapeCsvCell(column.example)).join(",");
  return `${headerRow}\n${exampleRow}\n`;
}

/** Triggers a browser download of `vulnerabilities-template.csv`. */
export function downloadVulnerabilityTemplateCsv() {
  const blob = new Blob([buildVulnerabilityTemplateCsv()], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "vulnerabilities-template.csv";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
