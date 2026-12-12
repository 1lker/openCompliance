import { Text, type TextProps } from "@astryxdesign/core/Text";
import "./ui.css";
import { keepWholeUnitsInNode } from "./wholeUnits";

/** Text a person wrote, such as a request or a review reason: its line breaks stay, long words wrap, and short units stay whole. */
export function WrittenText({ children, ...props }: TextProps) {
  return <Text {...props} className="oc-written-text">{keepWholeUnitsInNode(children)}</Text>;
}
