import { FileInput } from "@astryxdesign/core/FileInput";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import { ItemLines } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { readInvitationList, skippedReasons, type InvitedPerson } from "./bulkInvite";
import PresetChoices from "./PresetChoices";
import { memberRoles, type MemberPreset, type MemberRole, type NewMember, type SignInMethod } from "./transport";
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

/** Several people to invite at once, all with the same role and permissions. */
export type BulkInvitation = { people: InvitedPerson[]; role: MemberRole; presets: readonly MemberPreset[] };

function plural(count: number, one: string, many: string) {
  return `${count} ${count === 1 ? one : many}`;
}

export default function AddMemberDialog({ isOpen = true, method, busy, error, progress, onSubmit, onSubmitMany, onClose }: {
  isOpen?: boolean;
  method: SignInMethod;
  busy: boolean;
  error: string;
  /** While several people are being added: how many are done, of how many. */
  progress?: { done: number; total: number } | null;
  onSubmit: (input: NewMember) => void;
  onSubmitMany: (invitation: BulkInvitation) => void;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState<AddMemberDraft>(emptyDraft);
  const [errors, setErrors] = useState<MemberFieldErrors>({});
  const [mode, setMode] = useState<"one" | "many">("one");
  const [listText, setListText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [listError, setListError] = useState("");
  const list = useMemo(() => readInvitationList(listText), [listText]);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  useEffect(() => {
    if (!isOpen) return;
    setDraft(emptyDraft);
    setErrors({});
    setMode("one");
    setListText("");
    setFile(null);
    setListError("");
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

  function chooseFile(next: File | File[] | null) {
    const chosen = Array.isArray(next) ? next[0] ?? null : next;
    setFile(chosen);
    setListError("");
    if (!chosen) {
      setListText("");
      return;
    }
    chosen.text().then(setListText, () => setListError("Could not read the file. Choose it again, or paste the list."));
  }

  function submitMany() {
    const roleError = !draft.role || !(draft.role in memberRoles) ? "Choose a role." : undefined;
    const presetError = draft.role === "operator" && !draft.presets.length ? "Choose at least one permission." : undefined;
    const peopleError = list.people.length === 0
      ? "Enter at least one email address, or load them from a CSV file."
      : "";
    if (roleError || presetError || peopleError) {
      setErrors({ role: roleError, presets: presetError });
      setListError(peopleError);
      setFocusInvalid((count) => count + 1);
      return;
    }
    onSubmitMany({ people: list.people, role: draft.role as MemberRole, presets: draft.role === "operator" ? draft.presets : [] });
  }

  function submit() {
    if (busy) return;
    if (mode === "many") {
      submitMany();
      return;
    }
    const result = validateDraft(draft, method);
    if (result.errors) {
      setErrors(result.errors);
      setFocusInvalid((count) => count + 1);
      return;
    }
    onSubmit(result.input);
  }

  const isDirty = listText.trim() !== "" || (Object.keys(emptyDraft) as (keyof AddMemberDraft)[]).some((field) =>
    field === "presets"
      ? draft.presets.length !== emptyDraft.presets.length
        || draft.presets.some((preset, index) => preset !== emptyDraft.presets[index])
      : draft[field] !== emptyDraft[field],
  );
  return (
    <FormDrawer isOpen={isOpen} title={mode === "many" ? "Add members" : "Add member"} size={draft.role === "operator" ? "wide" : "default"}
      onClose={onClose} onSubmit={submit}
      submitLabel={mode === "many"
        ? progress ? `Adding ${progress.done + 1} of ${progress.total}` : list.people.length > 1 ? `Add ${list.people.length} members` : "Add member"
        : "Add member"}
      isSubmitting={busy} isDirty={isDirty} error={error || undefined} formRef={form}>
      <FormSection title="Invitation"
        description={mode === "many"
          ? "Each person gets their own invitation link. It works once, for 7 days."
          : method === "accessCode"
            ? "You get an invitation link to send them. It works once, for 7 days."
            : "You get an invitation link to send them. Their first sign-in through your identity provider links their account."}>
      <SegmentedControl label="How many people" value={mode} isDisabled={busy}
        onChange={(next) => { setMode(next === "many" ? "many" : "one"); setErrors({}); setListError(""); }}>
        <SegmentedControlItem value="one" label="One person" />
        <SegmentedControlItem value="many" label="Several people" />
      </SegmentedControl>
      {mode === "one" ? (
        <>
          <FieldPair>
          <TextInput label="Display name" value={draft.displayName} onChange={update("displayName")} onBlur={check("displayName")} isRequired
            hasAutoFocus isDisabled={busy} autoComplete="off" status={fieldStatus(errors.displayName)} />
          <TextInput label="Contact email" type="email" value={draft.contactEmail} onChange={update("contactEmail")} onBlur={check("contactEmail")}
            isOptional isDisabled={busy} autoComplete="off" inputMode="email" status={fieldStatus(errors.contactEmail)} />
          </FieldPair>
        </>
      ) : (
        <>
          <TextArea label="People" rows={6} value={listText} isDisabled={busy}
            description="One per line: an email, or a name and an email."
            onChange={(next) => { setListText(next); setListError(""); }}
            status={fieldStatus(listError || undefined)} />
          <FileInput label="Load from a CSV file" isLabelHidden placeholder="Load from a CSV file" accept=".csv,text/csv,text/plain"
            value={file} isDisabled={busy} onChange={chooseFile} />
          {list.skipped.length > 0 && (
            <ItemLines>
              <Text type="supporting" color="secondary" role="status">
                {plural(list.skipped.length, "line", "lines")} skipped
              </Text>
              {list.skipped.map((line) => (
                <Text key={`${line.line}:${line.text}`} type="supporting" color="secondary">
                  Line {line.line}: {skippedReasons[line.reason]}
                </Text>
              ))}
            </ItemLines>
          )}
        </>
      )}
      {mode === "one" && method === "oidc" && (
        <TextInput label="Identity provider subject" value={draft.oidcSubject} onChange={update("oidcSubject")} onBlur={check("oidcSubject")}
          isOptional isDisabled={busy} autoComplete="off" autoCapitalize="none" hasSpellCheck={false}
          description="Only when you know it. Without it, their first sign-in links their account."
          status={fieldStatus(errors.oidcSubject)} />
      )}
      </FormSection>
      <FormSection title="Access">
      <Selector label="Role" options={roleOptions} value={draft.role} onChange={update("role")} isRequired
        isDisabled={busy} status={fieldStatus(errors.role)} />
      {draft.role === "operator" && (
        <PresetChoices value={draft.presets} error={errors.presets} busy={busy} onChange={choosePresets} />
      )}
      </FormSection>
    </FormDrawer>
  );
}
