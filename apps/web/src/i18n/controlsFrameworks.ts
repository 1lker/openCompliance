import { formatNumber, i18n } from "./index";

/** For formatters and event handlers outside React. */
export const translate = i18n.getFixedT(null, "controls-frameworks");

/** Preserve the ungrouped English figures in register rows and catalogue cards. */
export function formatInlineCount(value: number) {
  return formatNumber(value, { useGrouping: i18n.language !== "en" });
}
