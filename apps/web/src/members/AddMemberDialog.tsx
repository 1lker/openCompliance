import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { FileInput } from "@astryxdesign/core/FileInput";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import { TITLE_MAX } from "../shared/limits";
import { ItemLines } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { readInvitationList, type InvitedPerson } from "./bulkInvite";
import PresetChoices from "./PresetChoices";
import { memberRoles, type MemberPreset, type MemberRole, type NewMember, type SignInMethod } from "./transport";
import { emptyDraft, validateDraft, type AddMemberDraft } from "./validation";

function fieldStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

/** Several people to invite at once, all with the same role and permissions. */
export type BulkInvitation = { people: InvitedPerson[]; role: MemberRole; presets: readonly MemberPreset[] };

export default function AddMemberDialog({ isOpen = true, method, givable, busy, error, progress, onSubmit, onSubmitMany, onClose }: {
  isOpen?: boolean;
  method: SignInMethod;
  givable: readonly MemberPreset[];
  busy: boolean;
  error: string;
  /** While several people are being added: how many are done, of how many. */
  progress?: { done: number; total: number } | null;
  onSubmit: (input: NewMember) => void;
  onSubmitMany: (invitation: BulkInvitation) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const blankDraft = useMemo<AddMemberDraft>(() => (
    { ...emptyDraft, presets: emptyDraft.presets.filter((preset) => givable.includes(preset)) }
  ), [givable]);
  const roleOptions = Object.entries(memberRoles)
    .filter(([value]) => value !== "operator" || givable.length > 0)
    .map(([value, label]) => ({ value, label, description: t(`members.description.${value}`) }));
  const [draft, setDraft] = useState<AddMemberDraft>(blankDraft);
  const [invalidFields, setInvalidFields] = useState<string[]>([]);
  const validation = validateDraft(draft, method, (key) =>
    t(`members.validation.${key}`, { limit: formatInlineCount(TITLE_MAX) }));
  const fieldError = (field: keyof AddMemberDraft) => invalidFields.includes(field) ? validation.errors?.[field] : undefined;
  const [mode, setMode] = useState<"one" | "many">("one");
  const [listText, setListText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [listErrorKey, setListErrorKey] = useState("");
  const list = useMemo(() => readInvitationList(listText), [listText]);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  useEffect(() => {
    if (!isOpen) return;
    setDraft(blankDraft);
    setInvalidFields([]);
    setMode("one");
    setListText("");
    setFile(null);
    setListErrorKey("");
  }, [isOpen]);
  const update = (field: Exclude<keyof AddMemberDraft, "presets">) => (value: string | null) => {
    setDraft((current) => ({ ...current, [field]: value ?? undefined }));
    setInvalidFields((current) => current.filter((key) => key !== field));
  };

  const choosePresets = (presets: MemberPreset[]) => {
    setDraft((current) => ({ ...current, presets }));
    setInvalidFields((current) => current.filter((key) => key !== "presets"));
  };

  const check = (field: Exclude<keyof AddMemberDraft, "presets">) => () => {
    const value = draft[field];
    if (!value?.trim()) return;
    if (validation.errors?.[field]) setInvalidFields((current) => current.includes(field) ? current : [...current, field]);
  };

  function chooseFile(next: File | File[] | null) {
    const chosen = Array.isArray(next) ? next[0] ?? null : next;
    setFile(chosen);
    setListErrorKey("");
    if (!chosen) {
      setListText("");
      return;
    }
    chosen.text().then(setListText, () => setListErrorKey("members.readFailed"));
  }

  function submitMany() {
    const invalid = (["role", "presets"] as const).filter((field) => validation.errors?.[field]);
    if (invalid.length || list.people.length === 0) {
      setInvalidFields(invalid);
      setListErrorKey(list.people.length === 0 ? "members.missingList" : "");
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
    if (validation.errors) {
      setInvalidFields(Object.keys(validation.errors));
      setFocusInvalid((count) => count + 1);
      return;
    }
    onSubmit(validation.input);
  }

  const isDirty = listText.trim() !== "" || (Object.keys(emptyDraft) as (keyof AddMemberDraft)[]).some((field) =>
    field === "presets"
      ? draft.presets.length !== blankDraft.presets.length
        || draft.presets.some((preset, index) => preset !== blankDraft.presets[index])
      : draft[field] !== emptyDraft[field],
  );
  return (
    <FormDrawer
      cancelLabel={t("cancel")} isOpen={isOpen} title={mode === "many" ? t("members.addMany") : t("members.add")} size={draft.role === "operator" ? "wide" : "default"}
      onClose={onClose} onSubmit={submit}
      submitLabel={mode === "many" && progress
        ? t("members.progress", { current: formatInlineCount(progress.done + 1), total: formatInlineCount(progress.total) })
        : mode === "many" && list.people.length > 0
          ? t("members.addCount", { count: list.people.length, value: formatInlineCount(list.people.length) })
          : t("members.add")}
      isSubmitting={busy} isDirty={isDirty} error={error || undefined} formRef={form}>
      <FormSection title={t("members.invitation")}
        description={mode === "many"
          ? t("members.manyHint")
          : method === "accessCode"
            ? t("members.linkHint")
            : t("members.oidcHint")}>
      <SegmentedControl label={t("members.howMany")} value={mode} isDisabled={busy}
        onChange={(next) => { setMode(next === "many" ? "many" : "one"); setInvalidFields([]); setListErrorKey(""); }}>
        <SegmentedControlItem value="one" label={t("members.one")} />
        <SegmentedControlItem value="many" label={t("members.many")} />
      </SegmentedControl>
      {mode === "one" ? (
        <>
          <FieldPair>
          <TextInput label={t("members.displayName")} value={draft.displayName} onChange={update("displayName")} onBlur={check("displayName")} isRequired
            hasAutoFocus isDisabled={busy} autoComplete="off" status={fieldStatus(fieldError("displayName"))} />
          <TextInput label={t("members.contactEmail")} type="email" value={draft.contactEmail} onChange={update("contactEmail")} onBlur={check("contactEmail")}
            isOptional isDisabled={busy} autoComplete="off" inputMode="email" status={fieldStatus(fieldError("contactEmail"))} />
          </FieldPair>
        </>
      ) : (
        <>
          <TextArea label={t("members.people")} rows={6} value={listText} isDisabled={busy}
            labelTooltip={t("members.onePerLine")}
            onChange={(next) => { setListText(next); setListErrorKey(""); }}
            status={fieldStatus(listErrorKey ? t(listErrorKey) : undefined)} />
          <FileInput label={t("members.csv")} isLabelHidden placeholder={t("members.csv")} accept=".csv,text/csv,text/plain"
            value={file} isDisabled={busy} onChange={chooseFile} />
          {list.skipped.length > 0 && (
            <ItemLines>
              <Text type="supporting" color="secondary" role="status">
                {t("members.skipped.count", { count: list.skipped.length, value: formatInlineCount(list.skipped.length) })}
              </Text>
              {list.skipped.map((line) => (
                <Text key={`${line.line}:${line.text}`} type="supporting" color="secondary">
                  {t("members.skipped.line", {
                    value: formatInlineCount(line.line),
                    reason: t(`members.skipped.${line.reason}`, { limit: formatInlineCount(TITLE_MAX) }),
                  })}
                </Text>
              ))}
            </ItemLines>
          )}
        </>
      )}
      {mode === "one" && method === "oidc" && (
        <TextInput label={t("members.oidcSubject")} value={draft.oidcSubject} onChange={update("oidcSubject")} onBlur={check("oidcSubject")}
          isOptional isDisabled={busy} autoComplete="off" autoCapitalize="none" hasSpellCheck={false}
          labelTooltip={t("members.oidcSubjectHint")}
          status={fieldStatus(fieldError("oidcSubject"))} />
      )}
      </FormSection>
      <FormSection title={t("connections.access")}>
      <Selector label={t("members.role")} options={roleOptions} value={draft.role} onChange={update("role")} isRequired
        isDisabled={busy} status={fieldStatus(fieldError("role"))} />
      {draft.role === "operator" && (
        <PresetChoices value={draft.presets} givable={givable} error={fieldError("presets")} busy={busy} onChange={choosePresets} />
      )}
      </FormSection>
    </FormDrawer>
  );
}
