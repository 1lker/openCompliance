import { Text, type TextProps } from "@astryxdesign/core/Text";
import "./ui.css";

/** Text a person wrote, such as a request or a review reason: its line breaks stay and long words wrap. */
export function WrittenText(props: TextProps) {
  return <Text {...props} className="oc-written-text" />;
}
