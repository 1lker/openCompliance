import { formatNumber, i18n } from "./index";

/** Helpers and event handlers resolve the current language at call time. */
export const translate = i18n.getFixedT(null, "workspace-admin");

export function formatInlineCount(value: number) {
  return formatNumber(value, { useGrouping: i18n.language !== "en" });
}
