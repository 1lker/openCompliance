import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type FormEvent } from "react";
import { hasDisplayName, memberLabel } from "../people/personRecord";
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

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (!role || role === member.role) {
      setValidation("Choose the new role.");
      return;
    }
    onSubmit(role);
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open && !busy) onClose(); }} purpose="form" width="min(32rem, 100%)">
      <DialogHeader title={`Change role for ${memberLabel(member)}`}
        subtitle={[!hasDisplayName(member) && member.memberId, `Current role: ${memberRoles[member.role]}`].filter(Boolean).join(" · ")}
        onOpenChange={(open) => { if (!open && !busy) onClose(); }} />
      <form noValidate onSubmit={submit}>
        <VStack gap={4} padding={4}>
          <Selector label="New role" options={options} value={role} width="100%" isRequired isDisabled={busy}
            onChange={(value) => { if (value && value in memberRoles) setRole(value as MemberRole); setValidation(""); }}
            status={validation ? { type: "error", message: validation } : undefined} />
          <Text as="p" type="supporting">
            {hasDisplayName(member) ? memberLabel(member) : "This member"} is signed out and signs in again with the new role. Review grants, audit engagement access,
            finding assignments and policy acknowledgement requests that only the current role can hold end now.
          </Text>
          {error && <Banner status="error" role="alert" title={error} />}
          <HStack gap={2} wrap="wrap" justify="end">
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
            <Button type="submit" label="Change role" isLoading={busy} isDisabled={busy} />
          </HStack>
        </VStack>
      </form>
    </Dialog>
  );
}
