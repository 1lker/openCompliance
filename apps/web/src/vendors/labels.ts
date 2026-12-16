import { formatNumber, i18n } from "../i18n";
import { formatCount } from "../ui/format";

// Resolve labels outside React (including exports and enum getters) in the current language.
export const translate = i18n.getFixedT(null, "vendors");

/** Inline figures were ungrouped in English before localization. */
export function formatInlineCount(value: number) {
  return i18n.language === "en" ? formatNumber(value, { useGrouping: false }) : formatCount(value);
}

export function signalCount({ met, total }: { met: number; total: number }) {
  return translate("signalsCount", { met: formatCount(met), total: formatCount(total) });
}

export function tierQuestion({ id, text }: { id: string; text: string }) {
  return id === "system_access" || id === "service_dependency" ? translate(id) : text;
}

export function tierAnswer(id: string, label: string) {
  return id === "yes" || id === "no" ? translate(id) : label;
}
