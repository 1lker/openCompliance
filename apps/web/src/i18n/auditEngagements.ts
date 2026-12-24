import { i18n } from "./index";
import { formatCount } from "../ui/format";

export const translate = i18n.getFixedT(null, "audit-engagements");

export function inlineCount(value: number) {
  return formatCount(value);
}
