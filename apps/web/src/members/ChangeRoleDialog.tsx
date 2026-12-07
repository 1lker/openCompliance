import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { hasDisplayName, memberLabel } from "../people/personRecord";
import { FormDialog } from "../ui/overlay/Dialogs";
import { memberRoles, type MemberRole, type MemberRow } from "./transport";

export default function ChangeRoleDialog({ member, busy, error, onSubmit, onClose }: {
  member: MemberRow & { role: MemberRole };
  busy: boolean;
  error: string;
  onSubmit: (role: MemberRole) => void;
  onClose: () => void;
}) {
  const [role, setRole] = useState<MemberRole>();
  const [validation, setValidation] = useState("");
  const options = Object.entries(memberRoles).map(([value, label]) => (
    value === member.role ? { value, label, description: "Current role", disabled: true } : { value, label }
  ));

  function submit() {
    if (busy) return;
    if (!role || role === member.role) {
      setValidation("Choose the new role.");
      return;
    }
    onSubmit(role);
  }

  return (
    <FormDialog
      title={`Change role for ${memberLabel(member)}`}
      subtitle={[!hasDisplayName(member) && member.memberId, `Current role: ${memberRoles[member.role]}`].filter(Boolean).join(" · ")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Change role"
      isSubmitting={busy}
      error={error || undefined}
    >
      <Selector
        label="New role"
        options={options}
        value={role}
        isRequired
        isDisabled={busy}
        onChange={(value) => { if (value && value in memberRoles) setRole(value as MemberRole); setValidation(""); }}
        status={validation ? { type: "error", message: validation } : undefined}
      />
      <Text as="p" color="secondary">
        {hasDisplayName(member) ? memberLabel(member) : "This member"} is signed out and signs in again with the new role. Review grants, audit engagement access,
        finding assignments and policy acknowledgement requests that only the current role can hold end now.
      </Text>
    </FormDialog>
  );
}
