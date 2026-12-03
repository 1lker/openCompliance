import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { memberRoles, type NewMember, type SignInMethod } from "./transport";
import { emptyDraft, validateDraft, type MemberDraft, type MemberFieldErrors } from "./validation";

const roleOptions = Object.entries(memberRoles).map(([value, label]) => ({ value, label }));

function fieldStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

export default function AddMemberDialog({ isOpen, method, busy, error, onSubmit, onClose }: {
  isOpen: boolean;
  method: SignInMethod;
  busy: boolean;
  error: string;
  onSubmit: (input: NewMember) => void;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState<MemberDraft>(emptyDraft);
  const [errors, setErrors] = useState<MemberFieldErrors>({});
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  const update = (field: keyof MemberDraft) => (value: string | null) => {
    setDraft((current) => ({ ...current, [field]: value ?? undefined }));
    setErrors((current) => ({ ...current, [field]: undefined }));
  };

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const result = validateDraft(draft, method);
    if (result.errors) {
      setErrors(result.errors);
      setFocusInvalid((count) => count + 1);
      return;
    }
    onSubmit(result.input);
  }

  function close() {
    if (busy) return;
    setDraft(emptyDraft);
    setErrors({});
    onClose();
  }

  return (
    <Drawer isOpen={isOpen} onOpenChange={(open) => { if (!open) close(); }} purpose="form" label="Add member" width={480}>
      <DrawerHeader
        title="Add member"
        subtitle={method === "accessCode"
          ? "They sign in with a one-time code you share with them."
          : "They sign in through your identity provider."}
        onOpenChange={(open) => { if (!open) close(); }}
      />
      <form ref={form} noValidate onSubmit={submit}>
        <VStack gap={4} padding={4}>
          <TextInput label="Display name" value={draft.displayName} onChange={update("displayName")} isRequired
            isDisabled={busy} autoComplete="off" status={fieldStatus(errors.displayName)} />
          <TextInput label="Member ID" value={draft.memberId} onChange={update("memberId")} isRequired
            description="Lowercase letters, digits, hyphens and underscores. It cannot be changed later."
            isDisabled={busy} autoComplete="off" autoCapitalize="none" hasSpellCheck={false}
            status={fieldStatus(errors.memberId)} />
          <TextInput label="Contact email" type="email" value={draft.contactEmail} onChange={update("contactEmail")}
            isOptional isDisabled={busy} autoComplete="off" inputMode="email" status={fieldStatus(errors.contactEmail)} />
          <Selector label="Role" options={roleOptions} value={draft.role} onChange={update("role")} isRequired
            isDisabled={busy} width="100%" status={fieldStatus(errors.role)} />
          {method === "oidc" && (
            <TextInput label="Identity provider subject" value={draft.oidcSubject} onChange={update("oidcSubject")}
              isRequired isDisabled={busy} autoComplete="off" autoCapitalize="none" hasSpellCheck={false}
              description="The stable subject identifier your identity provider sends for this person."
              status={fieldStatus(errors.oidcSubject)} />
          )}
          {error && <Banner status="error" role="alert" title={error} />}
          <HStack gap={2} wrap="wrap" justify="end">
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
            <Button type="submit" label="Add member" isLoading={busy} isDisabled={busy} />
          </HStack>
        </VStack>
      </form>
    </Drawer>
  );
}
