import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import PresetChoices from "./PresetChoices";
import { memberRoles, type MemberPreset, type NewMember, type SignInMethod } from "./transport";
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
  useEffect(() => {
    if (!isOpen) return;
    setDraft(emptyDraft);
    setErrors({});
  }, [isOpen]);
  const update = (field: Exclude<keyof MemberDraft, "presets">) => (value: string | null) => {
    setDraft((current) => ({ ...current, [field]: value ?? undefined }));
    setErrors((current) => ({ ...current, [field]: undefined }));
  };

  const choosePresets = (presets: MemberPreset[]) => {
    setDraft((current) => ({ ...current, presets }));
    setErrors((current) => ({ ...current, presets: undefined }));
  };

  const check = (field: Exclude<keyof MemberDraft, "presets">) => () => {
    const value = draft[field];
    if (!value?.trim()) return;
    const message = validateDraft(draft, method).errors?.[field];
    if (message) setErrors((current) => ({ ...current, [field]: message }));
  };

  function submit() {
    if (busy) return;
    const result = validateDraft(draft, method);
    if (result.errors) {
      setErrors(result.errors);
      setFocusInvalid((count) => count + 1);
      return;
    }
    onSubmit(result.input);
  }

  const isDirty = (Object.keys(emptyDraft) as (keyof MemberDraft)[]).some((field) => draft[field] !== emptyDraft[field]);
  return (
    <FormDrawer isOpen={isOpen} title="Add member"
      subtitle={method === "accessCode"
        ? "They sign in with a one-time code you share with them."
        : "They sign in through your identity provider."}
      onClose={onClose} onSubmit={submit} submitLabel="Add member" isSubmitting={busy} isDirty={isDirty} error={error || undefined} formRef={form}>
      <TextInput label="Display name" value={draft.displayName} onChange={update("displayName")} onBlur={check("displayName")} isRequired
        isDisabled={busy} autoComplete="off" status={fieldStatus(errors.displayName)} />
      <TextInput label="Member ID" value={draft.memberId} onChange={update("memberId")} onBlur={check("memberId")} isRequired
        description="Lowercase letters, digits, hyphens and underscores. It cannot be changed later."
        isDisabled={busy} autoComplete="off" autoCapitalize="none" hasSpellCheck={false}
        status={fieldStatus(errors.memberId)} />
      <TextInput label="Contact email" type="email" value={draft.contactEmail} onChange={update("contactEmail")} onBlur={check("contactEmail")}
        isOptional isDisabled={busy} autoComplete="off" inputMode="email" status={fieldStatus(errors.contactEmail)} />
      <Selector label="Role" options={roleOptions} value={draft.role} onChange={update("role")} isRequired
        isDisabled={busy} width="100%" status={fieldStatus(errors.role)} />
      {draft.role === "operator" && (
        <PresetChoices value={draft.presets} error={errors.presets} busy={busy} onChange={choosePresets} />
      )}
      {method === "oidc" && (
        <TextInput label="Identity provider subject" value={draft.oidcSubject} onChange={update("oidcSubject")} onBlur={check("oidcSubject")}
          isRequired isDisabled={busy} autoComplete="off" autoCapitalize="none" hasSpellCheck={false}
          description="The stable subject identifier your identity provider sends for this person."
          status={fieldStatus(errors.oidcSubject)} />
      )}
    </FormDrawer>
  );
}
