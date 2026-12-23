import { formatNumber, i18n } from "../i18n";

/** For connector data and messages produced outside React. */
export const connectorText = i18n.getFixedT(null, "evidence-connectors");

/** Ends a text that stands beside another sentence. */
export const asSentence = (text: string) => (/[.!?\u3002]$/.test(text) ? text : connectorText("connectors.say.sentence", { text }));

/** These counters historically render ungrouped in English. */
export function connectorCount(value: number) {
  return formatNumber(value, { useGrouping: i18n.language !== "en" });
}

/** Match dotted İ in translated labels and ASCII I in provider names and identifiers. */
export function searchText(value: string, language: string) {
  return language === "tr" ? value.replaceAll("İ", "i").toLowerCase() : value.toLowerCase();
}

/** Keep unknown provider-defined levels readable without interpreting them as a known severity. */
export function severityName(value: string) {
  const level = value.trim().toLowerCase();
  switch (level) {
    case "critical":
    case "high":
    case "medium":
    case "low":
    case "info":
    case "other":
      return connectorText(`connectors.severity.${level}`);
    default:
      return level.charAt(0).toUpperCase() + level.slice(1);
  }
}

/** A setting counted in days, or that it is not set. */
export function daysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2", { count: days, amount: connectorCount(days) });
}
