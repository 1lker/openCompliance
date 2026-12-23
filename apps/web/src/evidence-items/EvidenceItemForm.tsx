import { evidenceText } from "../evidence/messages";
import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { INTERVAL_LABELS } from "../controls/evidenceType";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblems } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  ITEM_CADENCE_LABELS, ITEM_NEED_LABELS, ITEM_TYPE_LABELS,
  type EvidenceItem, type EvidenceItemCadence, type EvidenceItemDefinition, type EvidenceItemNeed, type EvidenceItemType,
} from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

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
  const { t } = useTranslation("evidence-connectors");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [type, setType] = useState<EvidenceItemType>("document");
  const [cadence, setCadence] = useState<EvidenceItemCadence>("kept_current");
  const [interval, setInterval] = useState<Interval | null>(null);
  const [providingRole, setProvidingRole] = useState("");
  const [need, setNeed] = useState<EvidenceItemNeed>("required");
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
    setNeed(item?.need ?? "required");
    setRequiredWhen(item?.requiredWhen ?? "");
    setDirty(false);
    setProblems({});
  }, [isOpen, item]);

  function clearProblem(field: ItemField) {
    setProblems((current) => clearFieldProblem(current, field));
  }

  function save() {
    const next: FieldProblems<ItemField> = {};
    if (!name.trim()) next.name = evidenceText("evidence.enterAName");
    if (!description.trim()) next.description = evidenceText("evidence.enterADescription");
    if (!providingRole.trim()) next.providingRole = evidenceText("evidence.enterTheRoleThatProvidesIt");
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
      title={item ? t("evidence.editEvidenceItem") : t("evidence.addEvidenceItem")}
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={save}
      submitLabel={item ? t("evidence.saveItem") : t("evidence.addItem")}
      isSubmitting={busy}
      isDirty={dirty}
      error={error && !hasFieldProblems(problems) ? error : undefined}
      onFormChange={() => setDirty(true)}
    >
      <FormSection title={t("evidence.basics")} description={item ? t("evidence.savingRecordsANewRevisionEarlierRevisions") : undefined}>
      <TextInput label={t("evidence.name")} value={name} onChange={(value) => { setName(value); setDirty(true); clearProblem("name"); }}
        isRequired hasAutoFocus isDisabled={busy} status={fieldStatus(problems, "name")} />
      <TextArea label={t("evidence.description")} labelTooltip={t("evidence.oneLineOnWhatTheEvidenceShows")} value={description} rows={2}
        onChange={(value) => { setDescription(value); setDirty(true); clearProblem("description"); }}
        isRequired isDisabled={busy} status={fieldStatus(problems, "description")} />
      <FieldPair>
      <Selector label={t("evidence.type")} value={type} options={options(ITEM_TYPE_LABELS)} isDisabled={busy}
        onChange={(value) => { if (has(ITEM_TYPE_LABELS, value)) { setType(value); setDirty(true); } }} />
      <TextInput label={t("evidence.providedBy")} labelTooltip={t("evidence.theRoleThatUsuallyProvidesItSuch")}
        value={providingRole} onChange={(value) => { setProvidingRole(value); setDirty(true); clearProblem("providingRole"); }}
        isRequired isDisabled={busy} status={fieldStatus(problems, "providingRole")} />
      </FieldPair>
      </FormSection>
      <FormSection title={t("evidence.collection")}>
      <FieldPair>
      <Selector label={t("evidence.howOften")} value={cadence} options={options(ITEM_CADENCE_LABELS)} isDisabled={busy}
        onChange={(value) => { if (has(ITEM_CADENCE_LABELS, value)) { setCadence(value); setDirty(true); } }} />
      {cadence === "periodic" && (
        <Selector label={t("evidence.collectionInterval")} labelTooltip={t("evidence.evidenceOlderThanOneIntervalIsStale")}
          value={interval} options={options(INTERVAL_LABELS)} hasClear isOptional isDisabled={busy}
          onChange={(value) => { setInterval(has(INTERVAL_LABELS, value) ? value : null); setDirty(true); }} />
      )}
      </FieldPair>
      <Selector label={t("evidence.need")} value={need} options={options(ITEM_NEED_LABELS)} isDisabled={busy}
        onChange={(value) => { if (has(ITEM_NEED_LABELS, value)) { setNeed(value); setDirty(true); } }} />
      {need === "required" && (
        <TextArea label={t("evidence.requiredWhen")} labelTooltip={t("evidence.leaveEmptyWhenItIsAlwaysRequired")} value={requiredWhen} rows={2}
          isOptional isDisabled={busy} onChange={(value) => { setRequiredWhen(value); setDirty(true); }} />
      )}
      </FormSection>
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
  const { t } = useTranslation("evidence-connectors");
  const [reason, setReason] = useState("");
  useEffect(() => { if (isOpen) setReason(""); }, [isOpen]);

  function submit() {
    if (!busy) onSave(reason.trim());
  }

  const { showMissing, missingStatus } = useMissingInput(reason.trim() ? null : ["reason", t("evidence.enterTheReason")], isOpen);
  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={t("evidence.markNotApplicable")}
      subtitle={item?.name}
      onSubmit={submit}
      submitLabel={t("evidence.markNotApplicable")}
      isSubmitting={busy}
      onMissing={showMissing}
      error={error || undefined}
    >
      <TextArea label={t("evidence.reason")} status={missingStatus("reason")} labelTooltip={t("evidence.whyItDoesNotApplyToThe")}
        value={reason} onChange={setReason} rows={3} isRequired hasAutoFocus isDisabled={busy} />
    </FormDialog>
  );
}
