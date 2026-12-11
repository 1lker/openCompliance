/**
 * CSV import column definitions and template builder derived directly from the API importer
 * (`apps/api/crates/controls/src/vulnerabilities/import.rs::map_header`).
 *
 * The server normalizes headers by lowercasing and replacing spaces/hyphens with underscores,
 * so human-readable headers such as `"Found date"` and `"External key"` parse directly.
 */
export interface VulnerabilityCsvColumn {
  /** Header written into the downloadable CSV template (accepted directly by `map_header`). */
  header: string;
  /** Plain human-readable column name shown in the import drawer. */
  label: string;
  /** Whether the server rejects imports missing this column. */
  required: boolean;
  /** Valid example cell value for the template row (previews cleanly if uploaded directly). */
  example: string;
}

export const VULNERABILITY_CSV_COLUMNS: readonly VulnerabilityCsvColumn[] = [
  {
    header: "Title",
    label: "Title",
    required: true,
    example: "OpenSSL out-of-bounds read",
  },
  {
    header: "Severity",
    label: "Severity",
    required: true,
    example: "high",
  },
  {
    header: "Found date",
    label: "Found date",
    required: true,
    example: "2026-12-01",
  },
  {
    header: "External key",
    label: "External key",
    required: false,
    example: "SCAN-001",
  },
  {
    header: "Description",
    label: "Description",
    required: false,
    example: "Outdated OpenSSL package on ingress gateway.",
  },
  {
    header: "Severity scale",
    label: "Severity scale",
    required: false,
    example: "cvss_v3",
  },
  {
    header: "CVSS score",
    label: "Severity score (CVSS)",
    required: false,
    example: "7.5",
  },
  {
    header: "CVSS vector",
    label: "Score breakdown (CVSS vector)",
    required: false,
    example: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  },
  {
    header: "Affected scope",
    label: "Affected scope",
    required: false,
    example: "",
  },
  {
    header: "Owner",
    label: "Owner",
    required: false,
    example: "",
  },
  {
    header: "References",
    label: "References",
    required: false,
    example: "CVE-2026-12345",
  },
];

export const REQUIRED_CSV_COLUMN_LABELS: readonly string[] = VULNERABILITY_CSV_COLUMNS
  .filter((column) => column.required)
  .map((column) => column.label);

export const OPTIONAL_CSV_COLUMN_LABELS: readonly string[] = VULNERABILITY_CSV_COLUMNS
  .filter((column) => !column.required)
  .map((column) => column.label);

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
