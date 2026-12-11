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
  { header: "Title", required: true, example: "OpenSSL out-of-bounds read" },
  { header: "Severity", required: true, example: "high" },
  { header: "Found date", required: true, example: "2026-12-01" },
  { header: "External key", required: false, example: "SCAN-001" },
  { header: "Description", required: false, example: "Outdated OpenSSL package on ingress gateway." },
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
