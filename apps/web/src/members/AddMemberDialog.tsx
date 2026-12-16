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
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { readInvitationList, type InvitedPerson } from "./bulkInvite";
import PresetChoices from "./PresetChoices";
import { memberRoles, type MemberPreset, type MemberRole, type NewMember, type SignInMethod } from "./transport";
import { emptyDraft, validateDraft, type AddMemberDraft, type MemberFieldErrors } from "./validation";

function fieldStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

/** Several people to invite at once, all with the same role and permissions. */
export type BulkInvitation = { people: InvitedPerson[]; role: MemberRole; presets: readonly MemberPreset[] };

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
  const { t } = useTranslation("workspace-admin");
  const roleOptions = Object.entries(memberRoles)
    .map(([value, label]) => ({ value, label, description: t(`members.description.${value}`) }));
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
    chosen.text().then(setListText, () => setListError(t("members.readFailed")));
  }

  function submitMany() {
    const roleError = !draft.role || !(draft.role in memberRoles) ? t("members.validation.role") : undefined;
    const presetError = draft.role === "operator" && !draft.presets.length ? t("members.validation.permissions") : undefined;
    const peopleError = list.people.length === 0
      ? t("members.missingList")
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
    <FormDrawer isOpen={isOpen} title={mode === "many" ? t("members.addMany") : t("members.add")} size={draft.role === "operator" ? "wide" : "default"}
      subtitle={mode === "many"
        ? t("members.manyHint")
        : method === "accessCode"
          ? t("members.linkHint")
          : t("members.oidcHint")}
      onClose={onClose} onSubmit={submit}
      submitLabel={mode === "many" && progress
        ? t("members.progress", { current: formatInlineCount(progress.done + 1), total: formatInlineCount(progress.total) })
        : mode === "many" && list.people.length > 0
          ? t("members.addCount", { count: list.people.length, value: formatInlineCount(list.people.length) })
          : t("members.add")}
      isSubmitting={busy} isDirty={isDirty} error={error || undefined} formRef={form}>
      <SegmentedControl label={t("members.howMany")} value={mode} isDisabled={busy}
        onChange={(next) => { setMode(next === "many" ? "many" : "one"); setErrors({}); setListError(""); }}>
        <SegmentedControlItem value="one" label={t("members.one")} />
        <SegmentedControlItem value="many" label={t("members.many")} />
      </SegmentedControl>
      {mode === "one" ? (
        <>
          <TextInput label={t("members.displayName")} value={draft.displayName} onChange={update("displayName")} onBlur={check("displayName")} isRequired
            hasAutoFocus isDisabled={busy} autoComplete="off" status={fieldStatus(errors.displayName)} />
          <TextInput label={t("members.contactEmail")} type="email" value={draft.contactEmail} onChange={update("contactEmail")} onBlur={check("contactEmail")}
            isOptional isDisabled={busy} autoComplete="off" inputMode="email" status={fieldStatus(errors.contactEmail)} />
        </>
      ) : (
        <>
          <TextArea label={t("members.people")} rows={6} value={listText} isDisabled={busy}
            description={t("members.onePerLine")}
            onChange={(next) => { setListText(next); setListError(""); }}
            status={fieldStatus(listError || undefined)} />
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
      <Selector label={t("members.role")} options={roleOptions} value={draft.role} onChange={update("role")} isRequired
        isDisabled={busy} status={fieldStatus(errors.role)} />
      {draft.role === "operator" && (
        <PresetChoices value={draft.presets} error={errors.presets} busy={busy} onChange={choosePresets} />
      )}
      {mode === "one" && method === "oidc" && (
        <TextInput label={t("members.oidcSubject")} value={draft.oidcSubject} onChange={update("oidcSubject")} onBlur={check("oidcSubject")}
          isOptional isDisabled={busy} autoComplete="off" autoCapitalize="none" hasSpellCheck={false}
          description={t("members.oidcSubjectHint")}
          status={fieldStatus(errors.oidcSubject)} />
      )}
    </FormDrawer>
  );
}
