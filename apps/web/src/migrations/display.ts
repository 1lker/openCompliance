import { englishMessage, formatNumber, i18n } from "../i18n";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { formatDate } from "../ui/format";
import { entityTypeKeys, FRAMEWORK_SLUGS, type MigrationLimitSettings } from "./labels";
import type {
  MigrationCounts,
  MigrationImportSummary,
  ObservationPeriod,
  SourcePlatform,
} from "./transport";
import { fileScanRefusals } from "../shared/fileScan";

const KB = 1024;
const MB = KB * KB;

/** Formats byte limits in plain KB/MB without binary MiB/KiB notation. */
export function formatMegabytes(bytes: number): string {
  if (bytes < KB) return translate("migrations.labels.size.bytes", { value: formatInlineCount(bytes) });
  if (bytes < MB) return translate("migrations.labels.size.kb", { value: formatInlineCount(Math.round(bytes / KB)) });
  const mb = bytes / MB;
  const digits = Number.isInteger(mb) ? 0 : 1;
  return translate("migrations.labels.size.mb", {
    value: formatNumber(mb, {
      useGrouping: i18n.language !== "en",
      minimumFractionDigits: digits,
      maximumFractionDigits: digits,
    }),
  });
}

export const sourcePlatformLabels: Record<SourcePlatform, string> = {
  get ciso_assistant() { return translate("migrations.labels.platform.ciso_assistant"); },
  get drata() { return translate("migrations.labels.platform.drata"); },
};

export const sourcePlatformFileLabel: Record<SourcePlatform, string> = {
  get ciso_assistant() { return translate("migrations.labels.file.ciso_assistant"); },
  get drata() { return translate("migrations.labels.file.drata"); },
};

export function sourcePlatformMissingFileMessage(sourcePlatform: SourcePlatform): string {
  return translate(`migrations.labels.missingFile.${sourcePlatform}`);
}

/** Builds plain-language file-input guidance from live server settings without hardcoding byte limits. */
export function fileInputDescription(
  sourcePlatform: SourcePlatform,
  settings?: MigrationLimitSettings,
): string {
  const extensions = translate(`migrations.labels.extension.${sourcePlatform}`);
  if (!settings) return translate("migrations.labels.fileHint", { extensions });
  const fileLimit = formatMegabytes(settings.maxEvidenceFileBytes);
  return settings.maxStagedArchiveBytes === null
    ? translate("migrations.labels.fileLimit", { extensions, fileLimit })
    : translate("migrations.labels.archiveLimit", {
      extensions, fileLimit, archiveLimit: formatMegabytes(settings.maxStagedArchiveBytes),
    });
}

function englishLabels(kind: "reason" | "detail"): Record<string, string> {
  return englishMessage<Record<string, string>>("workspace-admin", `migrations.labels.${kind}`) ?? {};
}

// Some API details repeat the finding summary. Match those before localizing so they still collapse.
const detailKeys = new Map<string, string>([
  ...Object.entries(englishLabels("reason")).map(([code, text]) => [text, `migrations.labels.reason.${code}`] as const),
  ...Object.entries(englishLabels("detail")).map(([code, text]) => [text, `migrations.labels.detail.${code}`] as const),
]);

/** Replaces raw Open Compliance framework pack slugs with readable names. */
export function formatFrameworkText(text: string): string {
  let formatted = text;
  for (const [pattern, key] of FRAMEWORK_SLUGS) {
    formatted = formatted.replace(pattern, () => translate(key));
  }
  return formatted;
}

export function entityTypeLabel(kind: string): string {
  if (Object.hasOwn(entityTypeKeys, kind)) return translate(entityTypeKeys[kind]!);
  const bare = kind.includes(".") ? kind.slice(kind.lastIndexOf(".") + 1) : kind;
  const spaced = bare.replaceAll("_", " ").trim();
  return spaced ? `${spaced[0]!.toUpperCase()}${spaced.slice(1)}` : kind;
}

export function reasonCodeLabel(code: string): string {
  return Object.hasOwn(englishLabels("reason"), code)
    ? translate(`migrations.labels.reason.${code}`)
    : code.replaceAll("_", " ");
}

export function formatObservationPeriod(period: ObservationPeriod | null): string {
  if (!period) return translate("migrations.labels.period.all");
  if (period.kind === "as_of") {
    return translate("migrations.labels.period.asOf", { date: formatDate(period.asOfOn) });
  }
  return translate("migrations.labels.period.range", {
    start: formatDate(period.periodFrom), end: formatDate(period.periodUntil),
  });
}

/** Formats an import record's display title from its archive filename or source workspace. */
export function importDisplayTitle(summary: Pick<MigrationImportSummary, "archiveFileName" | "sourceWorkspaceName" | "sourcePlatform">): string {
  if (summary.archiveFileName?.trim()) return summary.archiveFileName.trim();
  const platform = sourcePlatformLabels[summary.sourcePlatform];
  const workspace = summary.sourceWorkspaceName?.trim();
  return workspace
    ? translate("migrations.labels.title.workspace", { platform, workspace })
    : translate("migrations.labels.title.fallback", { platform });
}

/** Compact summary sentence for one import row's preserved counts. */
export function preservedSummary(counts: MigrationCounts): string {
  const controls = counts.controlsCreated + counts.controlsReused;
  const documents = counts.evidenceDocumentsCreated + counts.evidenceDocumentsReused;
  const policies = counts.policiesCreated + counts.policiesReused;
  const parts: string[] = [];
  if (controls > 0) parts.push(translate("migrations.labels.summary.controls", { count: controls, value: formatInlineCount(controls) }));
  if (documents > 0) parts.push(translate("migrations.labels.summary.documents", { count: documents, value: formatInlineCount(documents) }));
  if (policies > 0) parts.push(translate("migrations.labels.summary.policies", { count: policies, value: formatInlineCount(policies) }));
  return parts.length > 0 ? parts.join(", ") : translate("migrations.labels.summary.empty");
}

const ISO_DATE_IN_TEXT = /\b\d{4}-\d{2}-\d{2}\b/g;

/** Replaces standalone ISO dates and raw framework slugs in server detail sentences with readable formats. */
export function formatDetailText(text: string): string {
  const key = detailKeys.get(text);
  if (key) return translate(key);
  return formatFrameworkText(text.replace(ISO_DATE_IN_TEXT, (iso) => formatDate(iso)));
}

/** Maps a migration API error into a clear operator-facing message. */
export function migrationErrorMessage(
  code: string | undefined,
  action: "preview" | "import",
  sourcePlatform: SourcePlatform = "ciso_assistant",
): string {
  if (code && Object.hasOwn(fileScanRefusals, code)) return fileScanRefusals[code]!;
  switch (code) {
    case "archive_empty":
      return translate(`migrations.labels.error.empty.${sourcePlatform}`);
    case "archive_too_large":
      return translate("migrations.labels.error.tooLarge");
    case "archive_invalid":
      return translate(`migrations.labels.error.invalid.${sourcePlatform}`);
    case "archive_digest_mismatch":
      return translate("migrations.labels.error.changed");
    case "upload_offset_mismatch":
      return translate("migrations.labels.error.offset");
    case "not_found":
      return translate("migrations.labels.error.expired");
    case "document_storage_unavailable":
      return translate("migrations.labels.error.storage");
    case "request_id_reused":
      return translate("migrations.labels.error.conflict");
    case "invalid_request":
      return translate("migrations.labels.error.invalidRequest");
    default:
      return translate(`migrations.labels.error.${action}`);
  }
}
