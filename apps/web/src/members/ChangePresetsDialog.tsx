import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { hasDisplayName } from "../people/personRecord";
import { memberLabel } from "./memberText";
import { FormDialog } from "../ui/overlay/Dialogs";
import PresetChoices from "./PresetChoices";
import { presetLabels, type MemberPreset, type MemberRow } from "./transport";

export default function ChangePresetsDialog({ member, givable, busy, error, onSubmit, onClose }: {
  member: MemberRow;
  givable: readonly MemberPreset[];
  busy: boolean;
  error: string;
  onSubmit: (presets: MemberPreset[]) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const current = member.presets ?? [];
  const [presets, setPresets] = useState<MemberPreset[]>([...current]);
  const [validationKey, setValidationKey] = useState("");

  function submit() {
    if (busy) return;
    if (!presets.length) {
      setValidationKey("members.validation.permissions");
      return;
    }
    if (presets.length === current.length && presets.every((preset) => current.includes(preset))) {
      setValidationKey("members.differentPermissions");
      return;
    }
    onSubmit(presets);
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={t("members.changePermissionsFor", { name: memberLabel(member) })}
      subtitle={[!hasDisplayName(member) && member.memberId, current.length && t("members.currentPermissions", { presets: presetLabels(current) })]
        .filter(Boolean).join(" · ") || undefined}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("members.changePermissions")}
      isSubmitting={busy}
      error={error || undefined}
    >
      {member.customRoleName && <Text>{t("members.removeCustomRole", { role: member.customRoleName })}</Text>}
      <PresetChoices
        value={presets}
        givable={givable}
        error={validationKey ? t(validationKey) : undefined}
        busy={busy}
        onChange={(next) => { setPresets(next); setValidationKey(""); }}
      />
      <Text as="p" color="secondary">
        {t("members.newPermissions", { name: hasDisplayName(member) ? memberLabel(member) : t("members.memberFallback") })}
      </Text>
    </FormDialog>
  );
}
