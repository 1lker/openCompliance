import { formatNumber, i18n } from "../i18n";

/** The units are in a catalogue the public Trust Center loads too: it shows the size of each document. */
const text = i18n.getFixedT(null, "shell-home");

const KIB = 1024;

/** A file's size as a reader sees it, such as "1.4 MiB". */
export function formatBytes(bytes: number): string {
  if (bytes < KIB) return text("fileSize.bytes", { amount: formatNumber(bytes) });
  if (bytes < KIB * KIB) return text("fileSize.kiB", { value: formatNumber(bytes / KIB, { minimumFractionDigits: 1, maximumFractionDigits: 1, useGrouping: false }) });
  return text("fileSize.miB", { value: formatNumber(bytes / (KIB * KIB), { minimumFractionDigits: 1, maximumFractionDigits: 1, useGrouping: false }) });
}
