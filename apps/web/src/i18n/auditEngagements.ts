import { i18n } from "./index";
import { formatCount } from "../ui/format";

export const translate = i18n.getFixedT(null, "audit-engagements");

// English inline counts historically use ungrouped digits.
export function inlineCount(value: number) {
  return i18n.language === "en" ? String(value) : formatCount(value);
}
