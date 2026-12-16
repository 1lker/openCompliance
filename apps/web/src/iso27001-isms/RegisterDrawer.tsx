import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { apiErrorCode, isAuthError, ApiError } from "../shared/apiError";
import { isOneOf, isValidText, trimProgramText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { DateField, toDateValue } from "../ui/DateField";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker } from "../ui/pickers/ControlPicker";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { refreshRegister, registers, saveRevision, statuses, statusOptions, suggestionsKey, type Draft, type Kind, type Revision, type Suggestion } from "./registerApi";

export default function RegisterDrawer({ access, kind, existing, review, suggestion, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  kind: Kind;
  existing: Revision | null;
  review: boolean;
  /** A suggestion the new record starts from; the record keeps it as its source. */
  suggestion?: Suggestion;
  onClose: () => void;
  onSaved: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const labels = registers[kind];
  const start = existing ?? suggestion;
  const [initial] = useState<Draft>(() => ({
    title: start?.title ?? "", details: start?.details ?? "", response: start?.response ?? "",
    ownerMemberId: existing?.owner.id ?? suggestion?.owner?.id ?? access.memberId, reviewOn: existing?.reviewOn ?? "",
    status: existing?.status ?? "draft", controls: existing?.controls ?? [], note: "",
  }));
  const [draft, setDraft] = useState(initial);
  const [submitted, setSubmitted] = useState(false);
  const [touched, setTouched] = useState<Partial<Record<keyof Draft, boolean>>>({});
  const request = useRef(createRequestId("isms"));
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  const client = useQueryClient();
  const mutation = useMutation({
    mutationFn: () => {
      const current = new AbortController();
      controller.current = current;
      return saveRevision(access, kind, existing, draft, request.current, current.signal, suggestion?.source);
    },
    onError: error => {
      if (existing && apiErrorCode(error) === "revision_changed") {
        refreshRegister(client, access, kind, existing.id);
      }
      if (apiErrorCode(error) === "already_accepted") {
        void client.invalidateQueries({ queryKey: suggestionsKey(access, kind) });
      }
    },
    onSuccess: id => { if (!controller.current?.signal.aborted) onSaved(id); },
  });
  const busy = mutation.isPending;
  const conflict = apiErrorCode(mutation.error) === "revision_changed";
  const accepted = apiErrorCode(mutation.error) === "already_accepted";
  function change(fields: Partial<Draft>) {
    setDraft(prev => ({ ...prev, ...fields }));
    request.current = createRequestId("isms");
    if (!conflict && !accepted) mutation.reset();
  }
  function field(key: "title" | "details" | "response" | "note", label: string) {
    const max = key === "title" ? TITLE_MAX : TEXT_MAX;
    return {
      label, value: draft[key], isDisabled: busy,
      onChange: (value: string) => change({ [key]: value }),
      onBlur: () => setTouched(prev => ({ ...prev, [key]: true })),
      status: (submitted || touched[key]) && !isValidText(trimProgramText(draft[key]), max)
        ? { type: "error" as const, message: draft[key].trim() ? "Keep within " + max + " characters." : "Complete this field." } : undefined,
    };
  }
  function submit() {
    setSubmitted(true);
    if (!isValidText(trimProgramText(draft.title), TITLE_MAX)
      || ![draft.details, draft.response, ...(review ? [draft.note] : [])].every(v => isValidText(trimProgramText(v), TEXT_MAX))
      || !isControlDate(draft.reviewOn) || !draft.ownerMemberId || draft.controls.length > LINKED_ITEMS_MAX
      || busy || conflict || accepted) return;
    mutation.mutate();
  }

  return (
    <FormDrawer
      isOpen size="wide" title={(review ? "Review " : existing ? "Edit " : "Add ") + labels.noun}
      subtitle={existing ? "Revision " + existing.revision : labels.label}
      onClose={onClose} onSubmit={submit} isSubmitting={busy}
      isDirty={JSON.stringify(draft) !== JSON.stringify(initial)}
      submitLabel={review ? "Record review" : existing ? "Save changes" : "Add " + labels.noun}
      disabledReason={conflict ? "This record changed. Reopen it to review the latest revision."
        : accepted ? "This suggestion is already a record in this register." : undefined}
      error={mutation.error instanceof ApiError && mutation.error.status === 404
        ? suggestion?.vendor
          ? "The owner, a linked control or the vendor is unavailable. Choose a current operator and check the links."
          : "The owner, a linked control or the record is unavailable. Choose a current operator and check the links."
        : mutation.isError && !conflict && !accepted ? "Could not save. Check the owner and linked controls, then try again." : undefined}
    >
      <FormSection title="Basics" description={existing || !suggestion ? undefined : suggestion.vendor ? "Prefilled from the vendor register" : "Prefilled from the company profile"}>
        <TextInput {...field("title", labels.title)} />
        <TextArea rows={3} {...field("details", labels.details)} />
        <TextArea rows={3} {...field("response", labels.response)} />
      </FormSection>
      <FormSection title="Ownership and review">
        <PersonPicker access={access} role="operator" label="Owner" isRequired isDisabled={busy}
          knownPeople={existing ? [existing.owner] : suggestion?.owner ? [suggestion.owner] : []} value={draft.ownerMemberId}
          onChange={ownerMemberId => change({ ownerMemberId })} onAuthFailure={onAccessChange}
          status={submitted && !draft.ownerMemberId ? { type: "error", message: "Choose an owner." } : undefined} />
        <FieldPair>
          <DateField label="Next review" utcSuffix={false} value={toDateValue(draft.reviewOn)}
            isDisabled={busy} onChange={value => change({ reviewOn: value ?? "" })}
            status={submitted && !isControlDate(draft.reviewOn) ? { type: "error", message: "Choose a review date." } : undefined} />
          <Selector label="Status" value={draft.status} options={statusOptions} isDisabled={busy}
            onChange={value => { if (isOneOf(statuses, value)) change({ status: value }); }} />
        </FieldPair>
        <ControlPicker access={access} label="Linked controls" isMultiple isOptional isDisabled={busy}
          value={draft.controls} onChange={controls => change({ controls })}
          status={draft.controls.length > LINKED_ITEMS_MAX ? { type: "error", message: "Link up to 30 controls." } : undefined}
          onAccessError={error => { if (isAuthError(error)) onAccessChange(error); }} />
        {review && <TextArea rows={3} {...field("note", "Review findings and decision")} />}
      </FormSection>
    </FormDrawer>
  );
}
