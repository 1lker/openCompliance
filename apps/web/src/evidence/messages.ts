import { formatNumber, i18n } from "../i18n";

export const evidenceText = i18n.getFixedT(null, "evidence-connectors");

export function evidenceCount(
  kind: "checks" | "requests" | "documents" | "answered" | "waiting" | "unloaded" | "showing",
  count: number,
) {
  return evidenceText(`evidence.${kind}`, { count, total: formatNumber(count, { useGrouping: i18n.language !== "en" }) });
}
