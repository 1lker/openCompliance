import { TextInput } from "@astryxdesign/core/TextInput";
import { Text } from "@astryxdesign/core/Text";
import { useId, type ComponentProps } from "react";
import { DescriptionTip } from "../DescriptionTip";

/** Keep the tip's touch target out of the label's line height. */
export function TipTextInput({ label, labelTooltip, ...props }: ComponentProps<typeof TextInput>) {
  const id = useId();
  const labelId = useId();
  return (
    <div className="oc-tip-field">
      <Text as="div" type="label">
        <label id={labelId} htmlFor={id}>{label}</label>
        {labelTooltip && <DescriptionTip inline title={label} description={labelTooltip} />}
      </Text>
      <TextInput {...props} id={id} aria-labelledby={labelId} label={label} isLabelHidden />
    </div>
  );
}
