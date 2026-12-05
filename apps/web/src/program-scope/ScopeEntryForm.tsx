import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { useState } from "react";
import { DateField } from "../ui/DateField";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { isScopeDay, normalizeScopeDefinition, scopeKinds, type ScopeDefinition, type ScopeRegisterEntry } from "./transport";

const scopeOptions = Object.entries(scopeKinds).map(([value, label]) => ({ value, label }));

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
  const [kind, setKind] = useState<string | undefined>(editing?.kind);
  const [name, setName] = useState(editing?.name ?? "");
  const [description, setDescription] = useState(editing?.description ?? "");
  const [today] = useState(() => new Date().toISOString().slice(0, 10));
  const [inScopeFrom, setInScopeFrom] = useState(today);
  const [submitted, setSubmitted] = useState(false);
  const input = normalizeScopeDefinition(kind, name, description);
  const title = editing ? `Edit ${editing.name}` : "Add scope entry";

  const dayValid = editing !== undefined || isScopeDay(inScopeFrom);

  function submit() {
    setSubmitted(true);
    if (!busy && input && dayValid) save(input, editing ? undefined : inScopeFrom);
  }

  const missing = !kind ? "Choose a scope type." : !input ? "Enter a name and a description."
    : !dayValid ? "Choose the first day in scope." : "";
  const isDirty = kind !== editing?.kind || name !== (editing?.name ?? "") || description !== (editing?.description ?? "")
    || (editing === undefined && inScopeFrom !== today);
  return (
    <FormDrawer title={title} onClose={close} onSubmit={submit} submitLabel={editing ? "Save revision" : "Save scope entry"}
      isSubmitting={busy} isDirty={isDirty} disabledReason={missing || undefined} error={error || undefined}>
      {editing && <Text type="supporting">Saves revision {editing.revision + 1}. Earlier revisions stay in the history.</Text>}
      <Selector label="Scope type" options={scopeOptions} value={kind} onChange={setKind} isRequired
        isDisabled={busy || editing !== undefined} width="100%"
        description={editing ? "The type of a recorded entry does not change." : undefined}
        status={submitted && !kind ? { type: "error", message: "Choose a scope type." } : undefined} />
      <TextInput label="Name" value={name} onChange={setName} isRequired isDisabled={busy} data-autofocus
        description="Up to 120 characters."
        status={submitted && !input && name.trim() === "" ? { type: "error", message: "Enter a name." } : undefined} />
      <TextArea label="Description" value={description} onChange={setDescription} isRequired isDisabled={busy}
        description="Up to 1,000 characters."
        status={submitted && !input && description.trim() === "" ? { type: "error", message: "Enter a description." } : undefined} />
      {!editing && (
        <DateField label="In scope from" isRequired isDisabled={busy}
          value={(inScopeFrom || undefined) as DateInputProps["value"]} onChange={(value) => setInScopeFrom(value ?? "")}
          description="UTC, first included day. Choose an earlier day when the entry was already in scope."
          status={submitted && !dayValid ? { type: "error", message: "Choose the first day in scope." } : undefined} />
      )}
    </FormDrawer>
  );
}
