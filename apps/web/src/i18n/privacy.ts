import { formatNumber, i18n } from "./index";

/** For formatters and event handlers outside React. */
export const translate = i18n.getFixedT(null, "privacy");

/** Preserve the ungrouped figures used in English labels and messages. */
export function formatInlineCount(value: number) {
  return formatNumber(value, { useGrouping: i18n.language !== "en" });
}
