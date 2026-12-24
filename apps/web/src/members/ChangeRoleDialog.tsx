import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { hasDisplayName } from "../people/personRecord";
import { memberLabel } from "./memberText";
import { FormDialog } from "../ui/overlay/Dialogs";
import { mayGiveUnchosenPresets, memberRoles, type MemberPreset, type MemberRole, type MemberRow } from "./transport";

export default function ChangeRoleDialog({ member, givable, busy, error, onSubmit, onClose }: {
  member: MemberRow & { role: MemberRole };
  givable: readonly MemberPreset[];
  busy: boolean;
  error: string;
  onSubmit: (role: MemberRole) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const [role, setRole] = useState<MemberRole>();
  const [invalid, setInvalid] = useState(false);
  const options = Object.entries(memberRoles)
    .filter(([value]) => value !== "operator" || member.role === "operator" || mayGiveUnchosenPresets(givable))
    .map(([value, label]) => (
      value === member.role ? { value, label, description: t("members.currentRole"), disabled: true } : { value, label }
    ));

  function submit() {
    if (busy) return;
    if (!role || role === member.role) {
      setInvalid(true);
      return;
    }
    onSubmit(role);
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={t("members.changeRoleFor", { name: memberLabel(member) })}
      subtitle={[!hasDisplayName(member) && member.memberId, t("members.roleNow", { role: memberRoles[member.role] })].filter(Boolean).join(" · ")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("members.changeRole")}
      isSubmitting={busy}
      error={error || undefined}
    >
      {member.customRoleName && <Text>{t("members.roleRemovesCustomRole", { role: member.customRoleName })}</Text>}
      <Selector
        label={t("members.newRole")}
        options={options}
        value={role}
        isRequired
        isDisabled={busy}
        onChange={(value) => { if (value && value in memberRoles) setRole(value as MemberRole); setInvalid(false); }}
        status={invalid ? { type: "error", message: t("members.chooseNewRole") } : undefined}
      />
      <Text as="p" color="secondary">
        {t("members.roleEffect", { name: hasDisplayName(member) ? memberLabel(member) : t("members.memberFallback") })}
      </Text>
    </FormDialog>
  );
}
