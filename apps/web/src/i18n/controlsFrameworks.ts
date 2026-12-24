import { formatNumber, i18n } from "./index";

/** For formatters and event handlers outside React. */
export const translate = i18n.getFixedT(null, "controls-frameworks");

/** A count inside a sentence, with the reader's thousands separator. */
export function formatInlineCount(value: number) {
  return formatNumber(value);
}
