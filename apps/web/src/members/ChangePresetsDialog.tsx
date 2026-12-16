import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { hasDisplayName, memberLabel } from "../people/personRecord";
import { FormDialog } from "../ui/overlay/Dialogs";
import PresetChoices from "./PresetChoices";
import { presetLabels, type MemberPreset, type MemberRow } from "./transport";

export default function ChangePresetsDialog({ member, busy, error, onSubmit, onClose }: {
  member: MemberRow;
  busy: boolean;
  error: string;
  onSubmit: (presets: MemberPreset[]) => void;
  onClose: () => void;
}) {
  const current = member.presets ?? [];
  const [presets, setPresets] = useState<MemberPreset[]>([...current]);
  const [validation, setValidation] = useState("");

  function submit() {
    if (busy) return;
    if (!presets.length) {
      setValidation("Choose at least one permission.");
      return;
    }
    if (presets.length === current.length && presets.every((preset) => current.includes(preset))) {
      setValidation("Choose different permissions.");
      return;
    }
    onSubmit(presets);
  }

  return (
    <FormDialog
      title={`Change permissions for ${memberLabel(member)}`}
      subtitle={[!hasDisplayName(member) && member.memberId, current.length && `Current: ${presetLabels(current)}`]
        .filter(Boolean).join(" · ") || undefined}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Change permissions"
      isSubmitting={busy}
      error={error || undefined}
    >
      {member.customRoleName && <Text>Changing permissions removes the custom role “{member.customRoleName}”.</Text>}
      <PresetChoices
        value={presets}
        error={validation || undefined}
        busy={busy}
        onChange={(next) => { setPresets(next); setValidation(""); }}
      />
      <Text as="p" color="secondary">
        {hasDisplayName(member) ? memberLabel(member) : "This member"} is signed out and signs in again with the new permissions.
      </Text>
    </FormDialog>
  );
}
