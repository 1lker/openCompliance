import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import PresetChoices from "./PresetChoices";
import { memberRoles, type MemberPreset, type NewMember, type SignInMethod } from "./transport";
import { emptyDraft, validateDraft, type AddMemberDraft, type MemberFieldErrors } from "./validation";

/** What each role is for, so whoever adds a member can tell an internal operator from the external roles. */
const roleDescriptions: Record<keyof typeof memberRoles, string> = {
  operator: "Someone on your team. You choose what they can do next.",
  reviewer: "An external auditor. Sees only what you share in an audit engagement.",
  tester: "An external penetration tester. Records the findings of their test.",
  participant: "An employee who acknowledges assigned policies and records changes.",
};

const roleOptions = (Object.keys(memberRoles) as (keyof typeof memberRoles)[])
  .map((value) => ({ value, label: memberRoles[value], description: roleDescriptions[value] }));

function fieldStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

export default function AddMemberDialog({ isOpen = true, method, busy, error, onSubmit, onClose }: {
  isOpen?: boolean;
  method: SignInMethod;
  busy: boolean;
  error: string;
  onSubmit: (input: NewMember) => void;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState<AddMemberDraft>(emptyDraft);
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
  const update = (field: Exclude<keyof AddMemberDraft, "presets">) => (value: string | null) => {
    setDraft((current) => ({ ...current, [field]: value ?? undefined }));
    setErrors((current) => ({ ...current, [field]: undefined }));
  };

  const choosePresets = (presets: MemberPreset[]) => {
    setDraft((current) => ({ ...current, presets }));
    setErrors((current) => ({ ...current, presets: undefined }));
  };

  const check = (field: Exclude<keyof AddMemberDraft, "presets">) => () => {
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

  const isDirty = (Object.keys(emptyDraft) as (keyof AddMemberDraft)[]).some((field) =>
    field === "presets"
      ? draft.presets.length !== emptyDraft.presets.length
        || draft.presets.some((preset, index) => preset !== emptyDraft.presets[index])
      : draft[field] !== emptyDraft[field],
  );
  return (
    <FormDrawer isOpen={isOpen} title="Add member" size={draft.role === "operator" ? "wide" : "default"}
      subtitle={method === "accessCode"
        ? "You get an invitation link to send them. It works once, for 7 days."
        : "You get an invitation link to send them. Their first sign-in through your identity provider links their account."}
      onClose={onClose} onSubmit={submit} submitLabel="Add member" isSubmitting={busy} isDirty={isDirty} error={error || undefined} formRef={form}>
      <TextInput label="Display name" value={draft.displayName} onChange={update("displayName")} onBlur={check("displayName")} isRequired
        hasAutoFocus isDisabled={busy} autoComplete="off" status={fieldStatus(errors.displayName)} />
      <TextInput label="Contact email" type="email" value={draft.contactEmail} onChange={update("contactEmail")} onBlur={check("contactEmail")}
        isOptional isDisabled={busy} autoComplete="off" inputMode="email" status={fieldStatus(errors.contactEmail)} />
      <Selector label="Role" options={roleOptions} value={draft.role} onChange={update("role")} isRequired
        isDisabled={busy} status={fieldStatus(errors.role)} />
      {draft.role === "operator" && (
        <PresetChoices value={draft.presets} error={errors.presets} busy={busy} onChange={choosePresets} />
      )}
      {method === "oidc" && (
        <TextInput label="Identity provider subject" value={draft.oidcSubject} onChange={update("oidcSubject")} onBlur={check("oidcSubject")}
          isOptional isDisabled={busy} autoComplete="off" autoCapitalize="none" hasSpellCheck={false}
          description="Only when you know it. Without it, their first sign-in links their account."
          status={fieldStatus(errors.oidcSubject)} />
      )}
    </FormDrawer>
  );
}
