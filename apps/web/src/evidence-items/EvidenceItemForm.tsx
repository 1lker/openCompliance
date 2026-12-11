import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { INTERVAL_LABELS } from "../controls/evidenceType";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblems } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  ITEM_CADENCE_LABELS, ITEM_NEED_LABELS, ITEM_TYPE_LABELS,
  type EvidenceItem, type EvidenceItemCadence, type EvidenceItemDefinition, type EvidenceItemNeed, type EvidenceItemType,
} from "./transport";

type Interval = keyof typeof INTERVAL_LABELS;
type ItemField = "name" | "description" | "providingRole";

const options = <T extends string>(labels: Record<T, string>) =>
  (Object.entries(labels) as [T, string][]).map(([value, label]) => ({ value, label }));

const has = <T extends string>(labels: Record<T, string>, value: string | null): value is T =>
  value !== null && Object.hasOwn(labels, value);

/** Adds an item to a control, or edits one; a saved edit is a new revision of the item. */
export function EvidenceItemFormDrawer({ isOpen, item, busy, error, onSave, onClose }: {
  isOpen: boolean;
  /** The item being edited; absent when adding. */
  item?: EvidenceItem;
  busy: boolean;
  error: string;
  onSave: (definition: EvidenceItemDefinition) => void;
  onClose: () => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [type, setType] = useState<EvidenceItemType>("document");
  const [cadence, setCadence] = useState<EvidenceItemCadence>("kept_current");
  const [interval, setInterval] = useState<Interval | null>(null);
  const [providingRole, setProvidingRole] = useState("");
  const [need, setNeed] = useState<EvidenceItemNeed>("suggested");
  const [requiredWhen, setRequiredWhen] = useState("");
  const [dirty, setDirty] = useState(false);
  const [problems, setProblems] = useState<FieldProblems<ItemField>>({});

  useEffect(() => {
    if (!isOpen) return;
    setName(item?.name ?? "");
    setDescription(item?.description ?? "");
    setType(item?.type ?? "document");
    setCadence(item?.cadence ?? "kept_current");
    setInterval(item?.interval ?? null);
    setProvidingRole(item?.providingRole ?? "");
    setNeed(item?.need ?? "suggested");
    setRequiredWhen(item?.requiredWhen ?? "");
    setDirty(false);
    setProblems({});
  }, [isOpen, item]);

  function clearProblem(field: ItemField) {
    setProblems((current) => clearFieldProblem(current, field));
  }

  function save() {
    const next: FieldProblems<ItemField> = {};
    if (!name.trim()) next.name = "Enter a name.";
    if (!description.trim()) next.description = "Enter a description.";
    if (!providingRole.trim()) next.providingRole = "Enter the role that provides it.";
    if (hasFieldProblems(next)) {
      setProblems(next);
      return;
    }
    setProblems({});
    onSave({
      name: name.trim(),
      description: description.trim(),
      type,
      cadence,
      interval: cadence === "periodic" ? interval : null,
      providingRole: providingRole.trim(),
      need,
      requiredWhen: need === "required" && requiredWhen.trim() ? requiredWhen.trim() : null,
      rule: type === "automated" ? item?.rule ?? null : null,
    });
  }

  return (
    <FormDrawer
      title={item ? "Edit evidence item" : "Add evidence item"}
      subtitle={item ? "Saving records a new revision. Earlier revisions stay in the item's history." : undefined}
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={save}
      submitLabel={item ? "Save item" : "Add item"}
      isSubmitting={busy}
      isDirty={dirty}
      error={error && !hasFieldProblems(problems) ? error : undefined}
      onFormChange={() => setDirty(true)}
    >
      <TextInput label="Name" value={name} onChange={(value) => { setName(value); setDirty(true); clearProblem("name"); }}
        isRequired hasAutoFocus isDisabled={busy} status={fieldStatus(problems, "name")} />
      <TextArea label="Description" description="One line on what the evidence shows." value={description} rows={2}
        onChange={(value) => { setDescription(value); setDirty(true); clearProblem("description"); }}
        isRequired isDisabled={busy} status={fieldStatus(problems, "description")} />
      <Selector label="Type" value={type} options={options(ITEM_TYPE_LABELS)} isDisabled={busy}
        onChange={(value) => { if (has(ITEM_TYPE_LABELS, value)) { setType(value); setDirty(true); } }} />
      <Selector label="How often" value={cadence} options={options(ITEM_CADENCE_LABELS)} isDisabled={busy}
        onChange={(value) => { if (has(ITEM_CADENCE_LABELS, value)) { setCadence(value); setDirty(true); } }} />
      {cadence === "periodic" && (
        <Selector label="Collection interval" description="Evidence older than one interval is stale. Leave empty until you decide."
          value={interval} options={options(INTERVAL_LABELS)} hasClear isOptional isDisabled={busy}
          onChange={(value) => { setInterval(has(INTERVAL_LABELS, value) ? value : null); setDirty(true); }} />
      )}
      <TextInput label="Provided by" description="The role that usually provides it, such as HR or Engineering."
        value={providingRole} onChange={(value) => { setProvidingRole(value); setDirty(true); clearProblem("providingRole"); }}
        isRequired isDisabled={busy} status={fieldStatus(problems, "providingRole")} />
      <Selector label="Need" value={need} options={options(ITEM_NEED_LABELS)} isDisabled={busy}
        onChange={(value) => { if (has(ITEM_NEED_LABELS, value)) { setNeed(value); setDirty(true); } }} />
      {need === "required" && (
        <TextArea label="Required when" description="Leave empty when it is always required." value={requiredWhen} rows={2}
          isOptional isDisabled={busy} onChange={(value) => { setRequiredWhen(value); setDirty(true); }} />
      )}
    </FormDrawer>
  );
}

/** Marks an item not applicable; the reason is the one field, is required and stays with the revision. */
export function NotApplicableDialog({ isOpen, item, busy, error, onSave, onClose }: {
  isOpen: boolean;
  item?: EvidenceItem;
  busy: boolean;
  error: string;
  onSave: (reason: string) => void;
  onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  useEffect(() => { if (isOpen) setReason(""); }, [isOpen]);
  const missing = reason.trim() === "";

  function submit() {
    if (!busy && !missing) onSave(reason.trim());
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title="Mark not applicable"
      subtitle={item?.name}
      onSubmit={submit}
      submitLabel="Mark not applicable"
      isSubmitting={busy}
      disabledReason={missing ? "Enter the reason." : undefined}
      error={error || undefined}
    >
      <TextArea label="Reason" description="Why it does not apply to the control. Auditors read it."
        value={reason} onChange={setReason} rows={3} isRequired hasAutoFocus isDisabled={busy} />
    </FormDialog>
  );
}
