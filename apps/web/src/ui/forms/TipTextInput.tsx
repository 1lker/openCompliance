import { TextInput } from "@astryxdesign/core/TextInput";
import type { ComponentProps } from "react";

/** Keep the label, optional marker and help button in the native field label. */
export function TipTextInput(props: ComponentProps<typeof TextInput>) {
  return <TextInput {...props} containerClassName="oc-inline-field-tip" />;
}
