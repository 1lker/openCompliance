import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { listRisks, type Risk } from "../risk-register/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker } from "../ui/pickers/ControlPicker";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { SearchPicker } from "../ui/pickers/SearchPicker";
import { fields, maximum, save, type Field, type Kind, type Revision } from "./api";

async function searchRisks(access: WorkspaceAccess, q: string, signal: AbortSignal) {
  return listRisks(access, null, signal, q);
}
const option = ({ id, title }: Revision["links"][number]) => ({ id, label: title });

export default function Editor({ access, kind, existing, onSaved, onClose, onAccessChange }: {
  access: WorkspaceAccess;
  kind: Kind;
  existing: Revision | null;
  onSaved: (id: string) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation(undefined, { keyPrefix: "governance" });
  const [initial] = useState(() => ({
    title: existing?.title ?? "", source: existing?.source ?? "", requirement: existing?.requirement ?? "",
    provider: existing?.provider ?? "", purpose: existing?.purpose ?? "", riskCategory: existing?.riskCategory ?? "",
    dataUsed: existing?.dataUsed ?? "", owner: existing?.owner.id ?? access.memberId, links: existing?.links ?? [],
  }));
  const [draft, setDraft] = useState(initial);
  const [requestId, setRequestId] = useState(() => createRequestId("governance"));
  const [submitted, setSubmitted] = useState(false);
  const mutation = useMutation({
    mutationFn: () => save(access, existing?.id, {
      workspaceId: access.workspaceId, memberId: access.memberId, kind, requestId,
      expectedRevision: existing?.revision, ownerMemberId: draft.owner, title: draft.title,
      linkedIds: draft.links.map(link => link.id),
      ...(kind === "obligation" ? { source: draft.source, requirement: draft.requirement } : {
        provider: draft.provider, purpose: draft.purpose, riskCategory: draft.riskCategory, dataUsed: draft.dataUsed,
      }),
    }),
  });
  const busy = mutation.isPending;
  const conflict = mutation.error instanceof ApiError && mutation.error.status === 409;
  function change(update: Partial<typeof draft>) {
    setDraft(prev => ({ ...prev, ...update }));
    setRequestId(createRequestId("governance"));
    if (!conflict) mutation.reset();
  }
  const invalid = (key: Field) => !isValidText(trimProgramText(draft[key]), maximum(key));
  const tooMany = draft.links.length > LINKED_ITEMS_MAX;
  function submit() {
    setSubmitted(true);
    if (busy || conflict || tooMany || !draft.owner || fields[kind].some(invalid)) return;
    mutation.mutate(undefined, { onSuccess: onSaved });
  }
  const picker = {
    access, isOptional: true, isDisabled: busy,
    status: tooMany ? { type: "error" as const, message: t("limit") } : undefined,
    onAccessError: (error: unknown) => { if (isAuthError(error)) onAccessChange(error); },
  };
  return (
    <FormDrawer isOpen size="wide" title={t((existing ? "edit_" : "add_") + kind)}
      onClose={onClose} onSubmit={submit} isSubmitting={busy} isDirty={JSON.stringify(initial) !== JSON.stringify(draft)}
      submitLabel={existing ? t("save") : t("add_" + kind)}
      disabledReason={conflict ? t("conflict") : undefined}
      error={mutation.error instanceof ApiError && mutation.error.status === 404 ? t("unavailable")
        : mutation.isError && !conflict ? t("failed") : undefined}>
      <FormSection title={t("basics")}>
        {fields[kind].map(key => {
          const props = {
            label: t(key === "title" ? "name_" + kind : key), value: draft[key], isDisabled: busy,
            onChange: (value: string) => change({ [key]: value }),
            status: submitted && invalid(key) ? { type: "error" as const,
              message: draft[key].trim() ? t("invalid", { max: maximum(key) }) : t("required") } : undefined,
          };
          return maximum(key) === TEXT_MAX ? <TextArea key={key} rows={3} {...props} /> : <TextInput key={key} {...props} />;
        })}
      </FormSection>
      <FormSection title={t("ownershipAndLinks")}>
        <PersonPicker access={access} role="operator" label={t("owner")} isRequired isDisabled={busy}
          value={draft.owner} knownPeople={existing ? [existing.owner] : []} onChange={owner => change({ owner })}
          onAuthFailure={onAccessChange} status={submitted && !draft.owner ? { type: "error", message: t("required") } : undefined} />
        {kind === "obligation" ? (
          <ControlPicker {...picker} isMultiple label={t("controls")} value={draft.links} onChange={links => change({ links })} />
        ) : (
          <SearchPicker<Risk> {...picker} isMultiple label={t("risks")} value={draft.links.map(option)}
            toItem={option} search={searchRisks}
            words={{ placeholder: t("placeholder"), emptyList: t("emptyList"), noMatch: t("noMatch"),
              moreMatch: t("moreMatch"), loadFailed: t("loadFailed") }}
            onChange={items => change({ links: items.map(({ id, label }) => ({ id, title: label })) })} />
        )}
      </FormSection>
    </FormDrawer>
  );
}
