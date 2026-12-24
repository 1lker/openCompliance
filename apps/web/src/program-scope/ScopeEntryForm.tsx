import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { useState } from "react";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { SCOPE_DESCRIPTION_MAX, SCOPE_NAME_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { isScopeDay, normalizeScopeDefinition, scopeKinds, type ScopeDefinition, type ScopeRegisterEntry } from "./transport";

/** Shared fields for creating or revising a Program scope entry inside any FormDrawer. */
export function ScopeEntryFields({
  kind,
  name,
  description,
  inScopeFrom,
  editing = false,
  busy,
  submitted,
  inputValid,
  dayValid = true,
  onKindChange,
  onNameChange,
  onDescriptionChange,
  onInScopeFromChange,
}: {
  kind: string | undefined;
  name: string;
  description: string;
  inScopeFrom?: string;
  editing?: boolean;
  busy: boolean;
  submitted: boolean;
  inputValid: boolean;
  dayValid?: boolean;
  onKindChange: (value: string) => void;
  onNameChange: (value: string) => void;
  onDescriptionChange: (value: string) => void;
  onInScopeFromChange?: (value: string) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  // Each type says in one line what it is for, so nobody has to guess between System, Organizational entity and Environment.
  const scopeOptions = Object.entries(scopeKinds).map(([value, label]) => ({ value, label, description: t(`scope.kindHint.${value}`) }));
  // Once a type is chosen, the empty fields show an example of that type, so the reader sees what to write.
  const example = kind && kind in scopeKinds
    ? { name: t(`scope.nameExample.${kind}`), description: t(`scope.descriptionExample.${kind}`) }
    : undefined;
  const nameTooLong = codePointLength(trimProgramText(name)) > SCOPE_NAME_MAX;
  const descriptionTooLong = codePointLength(trimProgramText(description)) > SCOPE_DESCRIPTION_MAX;
  return (
    <>
      {!editing && (
        <Selector label={t("scope.scopeType")} options={scopeOptions} value={kind} onChange={onKindChange} isRequired
          isDisabled={busy}
          status={submitted && !kind ? { type: "error", message: t("scope.chooseType") } : undefined} />
      )}
      <TextInput label={t("scope.name")} value={name} onChange={onNameChange} isRequired isDisabled={busy} data-autofocus
        placeholder={example?.name}
        status={nameTooLong ? { type: "error", message: t("scope.tooLong", { limit: formatInlineCount(SCOPE_NAME_MAX) }) }
          : submitted && !inputValid && name.trim() === "" ? { type: "error", message: t("scope.enterName") } : undefined} />
      <TextArea label={t("scope.description")} labelTooltip={editing ? t("scope.earlierRevisionsStay") : undefined}
        value={description} onChange={onDescriptionChange} isRequired isDisabled={busy}
        placeholder={example?.description}
        status={descriptionTooLong ? { type: "error", message: t("scope.tooLong", { limit: formatInlineCount(SCOPE_DESCRIPTION_MAX) }) }
          : submitted && !inputValid && description.trim() === "" ? { type: "error", message: t("scope.enterDescription") } : undefined} />
      {!editing && onInScopeFromChange && (
        <DateField label={t("scope.from")} isRequired isDisabled={busy}
          value={(inScopeFrom || undefined) as DateInputProps["value"]} onChange={(value) => onInScopeFromChange(value ?? "")}
          labelTooltip={t("scope.fromHint")}
          status={submitted && !dayValid ? { type: "error", message: t("scope.chooseFirstDay") } : undefined} />
      )}
    </>
  );
}

/**
 * Create or edit form in a Drawer. Adding states the first day in scope, today unless the entry was
 * in scope earlier; editing records a new revision of the name and description.
 */
export default function ScopeEntryForm({ editing, busy, error, save, close }: {
  editing?: ScopeRegisterEntry;
  busy: boolean;
  error: string;
  save: (input: ScopeDefinition, inScopeFrom?: string) => void;
  close: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const [kind, setKind] = useState<string | undefined>(editing?.kind);
  const [name, setName] = useState(editing?.name ?? "");
  const [description, setDescription] = useState(editing?.description ?? "");
  const [today] = useState(() => new Date().toISOString().slice(0, 10));
  const [inScopeFrom, setInScopeFrom] = useState(today);
  const [submitted, setSubmitted] = useState(false);
  const input = normalizeScopeDefinition(kind, name, description);
  const title = editing ? t("scope.editName", { name: editing.name }) : t("scope.add");

  const dayValid = editing !== undefined || isScopeDay(inScopeFrom);

  const newer = useNewerRecord({
    record: editing,
    valuesOf: () => ({ name: editing?.name ?? "", description: editing?.description ?? "" }),
    draft: { name, description },
    fields: [
      { key: "name", label: t("scope.name"), show: (values) => values.name },
      { key: "description", label: t("scope.description"), show: (values) => values.description },
    ],
    apply: (merged) => {
      setName(merged.name);
      setDescription(merged.description);
    },
    isBusy: busy,
    hasError: error !== "",
    resend: submit,
  });

  function submit() {
    setSubmitted(true);
    if (busy || !input || !dayValid) return;
    newer.onSave();
    save(input, editing ? undefined : inScopeFrom);
  }

  const isDirty = kind !== editing?.kind || name !== (editing?.name ?? "") || description !== (editing?.description ?? "")
    || (editing === undefined && inScopeFrom !== today);
  return (
    <FormDrawer
      isFrameless={!editing}
      cancelLabel={t("cancel")}
      title={title}
      subtitle={editing
        ? t("scope.savesRevision", { kind: scopeKinds[editing.kind], number: formatInlineCount(editing.revision + 1) })
        : undefined}
      size="default"
      onClose={close}
      onSubmit={submit}
      submitLabel={editing ? t("scope.saveRevision") : t("scope.saveEntry")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <ScopeEntryFields
        kind={kind}
        name={name}
        description={description}
        inScopeFrom={inScopeFrom}
        editing={editing !== undefined}
        busy={busy}
        submitted={submitted}
        inputValid={input !== undefined}
        dayValid={dayValid}
        onKindChange={setKind}
        onNameChange={setName}
        onDescriptionChange={setDescription}
        onInScopeFromChange={setInScopeFrom}
      />
    </FormDrawer>
  );
}
