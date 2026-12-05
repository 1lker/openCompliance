import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type FormEvent } from "react";
import { hasDisplayName, memberLabel } from "../people/personRecord";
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

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (!presets.length) {
      setValidation("Choose at least one preset.");
      return;
    }
    if (presets.length === current.length && presets.every((preset) => current.includes(preset))) {
      setValidation("Choose different presets.");
      return;
    }
    onSubmit(presets);
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open && !busy) onClose(); }} purpose="form" width="min(32rem, 100%)">
      <DialogHeader title={`Change presets for ${memberLabel(member)}`}
        subtitle={[!hasDisplayName(member) && member.memberId, current.length && `Current: ${presetLabels(current)}`]
          .filter(Boolean).join(" · ")}
        onOpenChange={(open) => { if (!open && !busy) onClose(); }} />
      <form noValidate onSubmit={submit}>
        <VStack gap={4} padding={4}>
          <PresetChoices value={presets} error={validation || undefined} busy={busy}
            onChange={(next) => { setPresets(next); setValidation(""); }} />
          <Text as="p" type="supporting">
            {hasDisplayName(member) ? memberLabel(member) : "This member"} is signed out and signs in again with the new presets.
          </Text>
          {error && <Banner status="error" role="alert" title={error} />}
          <HStack gap={2} wrap="wrap" justify="end">
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
            <Button type="submit" label="Change presets" isLoading={busy} isDisabled={busy} />
          </HStack>
        </VStack>
      </form>
    </Dialog>
  );
}
