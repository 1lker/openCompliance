import { i18n } from "./index";
import { formatCount } from "../ui/format";

// Resolve helper and option labels in the language active when they are read.
export const translate = i18n.getFixedT(null, "people");

export function inlineCount(value: number) {
  return formatCount(value);
}
