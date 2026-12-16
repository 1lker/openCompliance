import { formatNumber, i18n } from "../i18n";

/** For connector data and messages produced outside React. */
export const connectorText = i18n.getFixedT(null, "evidence-connectors");

/** These counters historically render ungrouped in English. */
export function connectorCount(value: number) {
  return formatNumber(value, { useGrouping: i18n.language !== "en" });
}

/** Match dotted İ in translated labels and ASCII I in provider names and identifiers. */
export function searchText(value: string, language: string) {
  return language === "tr" ? value.replaceAll("İ", "i").toLowerCase() : value.toLowerCase();
}
