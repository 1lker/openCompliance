import { Text, type TextProps } from "@astryxdesign/core/Text";
import "./ui.css";
import { keepWholeUnitsInNode, useInWideRegister } from "./wholeUnits";

/** Text a person wrote, such as a request or a review reason: its line breaks stay, long words wrap, and inside wide registers short units stay whole. */
export function WrittenText({ children, ...props }: TextProps) {
  const inWideRegister = useInWideRegister();
  return <Text {...props} className="oc-written-text">{inWideRegister ? keepWholeUnitsInNode(children) : children}</Text>;
}
