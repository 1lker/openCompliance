import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { normalizePolicyDraft, normalizePolicyReason, type PolicyChange, type PolicyDraft, type PolicyRevision } from "./transport";

type Errors = { title?: string; content?: string; changeClass?: string; reason?: string };

export default function PolicyDraftForm({ initial, busy, error, onSave, onCancel }: {
  initial?: PolicyRevision;
  busy: boolean;
  error: string;
  onSave: (draft: PolicyDraft, change?: PolicyChange) => void;
  onCancel: () => void;
}) {
  const [title, setTitle] = useState(initial?.title ?? "");
  const [content, setContent] = useState(initial?.content ?? "");
  const [changeClass, setChangeClass] = useState<PolicyChange["changeClass"]>();
  const [reason, setReason] = useState("");
  const [errors, setErrors] = useState<Errors>({});

  function submit() {
    const found: Errors = {};
    if (!normalizePolicyDraft(title, "x")) found.title = "Enter a title of up to 160 characters.";
    if (!normalizePolicyDraft("x", content)) found.content = "Enter policy text of up to 16,000 characters.";
    const changeReason = normalizePolicyReason(reason);
    if (initial && !changeClass) found.changeClass = "Choose whether this is a material or minor change.";
    else if (initial && changeClass === "minor" && !changeReason) found.reason = "Enter why this minor change needs no new acknowledgement.";
    setErrors(found);
    const draft = normalizePolicyDraft(title, content);
    if (draft && Object.keys(found).length === 0) onSave(draft, changeClass ? { changeClass, changeReason: changeReason ?? null } : undefined);
  }

  return (
    <FormDrawer title={initial ? "New draft revision" : "New policy"} size="wide"
      subtitle={initial ? `Saves revision ${initial.revision + 1} of this policy` : "Saves revision 1 as a draft"}
      submitLabel="Save draft" isSubmitting={busy} error={error} onSubmit={submit} onClose={onCancel}
      isDirty={title !== (initial?.title ?? "") || content !== (initial?.content ?? "") || changeClass !== undefined || reason !== ""}>
      <TextInput label="Policy title" value={title} onChange={setTitle} isDisabled={busy}
        status={errors.title ? { type: "error", message: errors.title } : undefined} />
      <TextArea label="Policy text" value={content} onChange={setContent} rows={12} isDisabled={busy}
        status={errors.content ? { type: "error", message: errors.content } : undefined} />
      {initial && (
        <RadioList label="Change class" value={changeClass ?? ""} isDisabled={busy} width="100%"
          status={errors.changeClass ? { type: "error", message: errors.changeClass } : undefined}
          onChange={(value) => setChangeClass(value as PolicyChange["changeClass"])}>
          <RadioListItem value="material" label="Material" description="People must acknowledge the new revision." align="first-line" />
          <RadioListItem value="minor" label="Minor" description="Wording or formatting only; a reason is required." align="first-line" />
        </RadioList>
      )}
      {changeClass === "minor" && (
        <TextArea label="Reason for a minor change" value={reason} onChange={setReason} isDisabled={busy}
          status={errors.reason ? { type: "error", message: errors.reason } : undefined} />
      )}
    </FormDrawer>
  );
}
