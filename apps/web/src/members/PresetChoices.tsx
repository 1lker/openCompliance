import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Text } from "@astryxdesign/core/Text";
import { memberPresets, type MemberPreset } from "./transport";

const presetOrder = Object.keys(memberPresets) as MemberPreset[];

function isPreset(value: string): value is MemberPreset {
  return value in memberPresets;
}

/** The presets an operator holds, chosen from the permission matrix's four. */
export default function PresetChoices({ value, error, busy, onChange }: {
  value: readonly MemberPreset[];
  error: string | undefined;
  busy: boolean;
  onChange: (presets: MemberPreset[]) => void;
}) {
  return (
    <CheckboxList label="Presets" description="What this operator may do. Choose one or more."
      value={[...value]} isRequired isDisabled={busy}
      status={error ? { type: "error", message: error } : undefined}
      onChange={(values) => onChange(presetOrder.filter((preset) => values.filter(isPreset).includes(preset)))}>
      {presetOrder.map((preset) => (
        <CheckboxListItem key={preset} value={preset} label={memberPresets[preset].label} align="first-line"
          // A node, not a string, so the whole description wraps on a narrow screen instead of truncating.
          description={<Text type="supporting">{memberPresets[preset].description}</Text>} />
      ))}
    </CheckboxList>
  );
}
