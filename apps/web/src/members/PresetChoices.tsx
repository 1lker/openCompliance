import { useTranslation } from "react-i18next";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Text } from "@astryxdesign/core/Text";
import { memberPresets, presetOrder, type MemberPreset } from "./transport";

function isPreset(value: string): value is MemberPreset {
  return value in memberPresets;
}

/** The presets an operator holds, chosen from those the signed-in administrator may give. */
export default function PresetChoices({ value, givable, error, busy, onChange }: {
  value: readonly MemberPreset[];
  givable: readonly MemberPreset[];
  error: string | undefined;
  busy: boolean;
  onChange: (presets: MemberPreset[]) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  // The preset reads like it opens everything, so what it leaves closed is said while it stands alone.
  const isAdministratorAlone = value.length === 1 && value[0] === "administrator";
  return (
    <CheckboxList label={t("members.operatorPermissions")} description={t("members.choosePermissions")}
      value={[...value]} isRequired isDisabled={busy}
      status={error ? { type: "error", message: error }
        : isAdministratorAlone ? { type: "warning", message: t("members.administratorAlone") } : undefined}
      onChange={(values) => onChange(presetOrder.filter((preset) => values.filter(isPreset).includes(preset)))}>
      {presetOrder.filter((preset) => givable.includes(preset)).map((preset) => (
        <CheckboxListItem key={preset} value={preset} label={memberPresets[preset].label} align="first-line"
          // A node, not a string, so the whole description wraps on a narrow screen instead of truncating.
          description={<Text type="supporting">{memberPresets[preset].description}</Text>} />
      ))}
    </CheckboxList>
  );
}
