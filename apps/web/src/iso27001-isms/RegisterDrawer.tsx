import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { i18n } from "../i18n";
import { apiErrorCode, isAuthError, ApiError } from "../shared/apiError";
import { isOneOf, isValidText, trimProgramText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import type { SavedField } from "../shared/savedChanges";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person } from "../ui/Person";
import { ControlPicker } from "../ui/pickers/ControlPicker";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { refreshRegister, registerPage, registers, saveRevision, statuses, statusOptions, suggestionsKey, type Draft, type Kind, type Revision, type Suggestion } from "./registerApi";

/** The form's fields as the record has them, or as a new record starts. */
function registerValues(record: Revision | null, suggestion: Suggestion | undefined, access: WorkspaceAccess): Draft {
  const start = record ?? suggestion;
  return {
    title: start?.title ?? "", details: start?.details ?? "", response: start?.response ?? "",
    ownerMemberId: record?.owner.id ?? suggestion?.owner?.id ?? access.memberId, reviewOn: record?.reviewOn ?? "",
    status: record?.status ?? "draft", controls: record?.controls ?? [], note: "",
  };
}

export default function RegisterDrawer({ access, kind, existing: opened, review, suggestion, onClose, onSaved, onAccessChange }: {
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
  const { t } = useTranslation("incidents-actions-registers");
  const labels = registers[kind];
  // The record as the form opened it: a background refresh must not move the revision a save is made on.
  const [existing, setExisting] = useState(opened);
  const initial = registerValues(existing, suggestion, access);
  const [draft, setDraft] = useState(initial);
  const [submitted, setSubmitted] = useState(false);
  const [touched, setTouched] = useState<Partial<Record<keyof Draft, boolean>>>({});
  const request = useRef(createRequestId("isms"));
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  const client = useQueryClient();
  const mutation = useMutation({
    mutationFn: async () => {
      const current = new AbortController();
      controller.current = current;
      try {
        return await saveRevision(access, kind, existing, draft, request.current, current.signal, suggestion?.source);
      } catch (failure: unknown) {
        if (existing && apiErrorCode(failure) === "revision_changed") {
          const history = await client.fetchQuery({ ...registerPage(access, kind, 0, { history: existing.id }), staleTime: 0 });
          const latest = history.records[0];
          if (!latest || latest.revision <= existing.revision) throw new Error("The newer revision could not be read");
          setExisting(latest);
        }
        throw failure;
      }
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
  const changedFields: SavedField<Draft>[] = [
    { key: "title", label: labels.title, show: shown => shown.title },
    { key: "details", label: labels.details, show: shown => shown.details },
    { key: "response", label: labels.response, show: shown => shown.response },
    {
      key: "ownerMemberId", label: t("owner"),
      show: shown => (existing?.owner.id === shown.ownerMemberId ? <Person person={existing.owner} inline /> : null),
    },
    { key: "reviewOn", label: t("nextReview"), show: shown => (shown.reviewOn ? <DateText value={shown.reviewOn} /> : t("notSet")) },
    { key: "status", label: t("status"), show: shown => statusOptions.find(option => option.value === shown.status)?.label },
    {
      key: "controls", label: t("linkedControls"),
      show: shown => (shown.controls.length > 0
        ? new Intl.ListFormat(i18n.language).format(shown.controls.map(control => control.title))
        : t("notSet")),
    },
  ];
  const newer = useNewerRecord<Draft>({
    record: existing ?? undefined,
    valuesOf: () => initial,
    draft,
    fields: changedFields,
    apply: merged => { setDraft(merged); request.current = createRequestId("isms"); },
    isBusy: busy,
    hasError: mutation.isError && !conflict,
    resend: submit,
  });
  function change(fields: Partial<Draft>) {
    setDraft(prev => ({ ...prev, ...fields }));
    request.current = createRequestId("isms");
    if (!accepted) mutation.reset();
  }
  function field(key: "title" | "details" | "response" | "note", label: string) {
    const max = key === "title" ? TITLE_MAX : TEXT_MAX;
    return {
      label, value: draft[key], isDisabled: busy,
      onChange: (value: string) => change({ [key]: value }),
      onBlur: () => setTouched(prev => ({ ...prev, [key]: true })),
      status: (submitted || touched[key]) && !isValidText(trimProgramText(draft[key]), max)
        ? { type: "error" as const, message: draft[key].trim() ? t("maxCharacters", { max: formatCount(max) }) : t("completeThisField") } : undefined,
    };
  }
  function submit() {
    setSubmitted(true);
    if (!isValidText(trimProgramText(draft.title), TITLE_MAX)
      || ![draft.details, draft.response, ...(review ? [draft.note] : [])].every(v => isValidText(trimProgramText(v), TEXT_MAX))
      || !isControlDate(draft.reviewOn) || !draft.ownerMemberId || draft.controls.length > LINKED_ITEMS_MAX
      || busy || accepted) return;
    newer.onSave();
    mutation.mutate();
  }

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen size="wide" title={review ? t("reviewRecord", { noun: labels.noun }) : existing ? t("edit", { noun: labels.noun }) : t("add", { noun: labels.noun })}
      subtitle={existing ? t("revisionNumberLabel", { revision: formatCount(existing.revision) }) : labels.label}
      onClose={onClose} onSubmit={submit} isSubmitting={busy}
      isDirty={JSON.stringify(draft) !== JSON.stringify(initial)}
      submitLabel={review ? t("recordReview") : existing ? t("saveChanges") : t("add", { noun: labels.noun })}
      disabledReason={accepted ? t("thisSuggestionIsAlreadyARecordIn") : undefined}
      error={mutation.error instanceof ApiError && mutation.error.status === 404
        ? suggestion?.vendor
          ? t("theOwnerALinkedControlOrThe")
          : t("recordUnavailable")
        : mutation.isError && !conflict && !accepted ? t("couldNotSaveCheckTheOwnerAnd") : undefined}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <FormSection isDescriptionShown title={t("basics")} description={existing || !suggestion ? undefined : suggestion.vendor ? t("prefilledFromTheVendorRegister") : t("prefilledFromTheCompanyProfile")}>
        <TextInput {...field("title", labels.title)} />
        <TextArea rows={3} {...field("details", labels.details)} />
        <TextArea rows={3} {...field("response", labels.response)} />
      </FormSection>
      <FormSection title={t("ownershipAndReview")}>
        <PersonPicker access={access} role="operator" label={t("owner")} isRequired isDisabled={busy}
          knownPeople={existing ? [existing.owner] : suggestion?.owner ? [suggestion.owner] : []} value={draft.ownerMemberId}
          onChange={ownerMemberId => change({ ownerMemberId })} onAuthFailure={onAccessChange}
          status={submitted && !draft.ownerMemberId ? { type: "error", message: t("chooseAnOwner") } : undefined} />
        <FieldPair>
          <DateField label={t("nextReview")} utcSuffix={false} value={toDateValue(draft.reviewOn)}
            isDisabled={busy} onChange={value => change({ reviewOn: value ?? "" })}
            status={submitted && !isControlDate(draft.reviewOn) ? { type: "error", message: t("chooseAReviewDate") } : undefined} />
          <Selector label={t("status")} value={draft.status} options={statusOptions} isDisabled={busy}
            onChange={value => { if (isOneOf(statuses, value)) change({ status: value }); }} />
        </FieldPair>
        <ControlPicker access={access} label={t("linkedControls")} isMultiple isOptional isDisabled={busy}
          value={draft.controls} onChange={controls => change({ controls })}
          status={draft.controls.length > LINKED_ITEMS_MAX ? { type: "error", message: t("linkUpTo30Controls") } : undefined}
          onAccessError={error => { if (isAuthError(error)) onAccessChange(error); }} />
        {review && <TextArea rows={3} {...field("note", t("reviewFindingsAndDecision"))} />}
      </FormSection>
    </FormDrawer>
  );
}
