import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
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
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { levels, records, safeSource, save, statuses, type Kind, type Revision } from "./api";
import { initialLinks, RelatedFields } from "./RelatedFields";

const short = ["title", "provider", "model", "source", "owedTo"];
type TextKey = "title" | "source" | "requirement" | "provider" | "purpose" | "dataUsed"
  | "owedTo" | "exclusionReason" | "model" | "affectedPeople" | "riskReason" | "oversight";

/** The form's fields as the record has them, or as a new record starts. */
function recordValues(existing: Revision | null, kind: Kind, access: WorkspaceAccess) {
  const d = existing?.details;
  return {
    title: existing?.title ?? "", source: existing?.source ?? "", requirement: existing?.requirement ?? "",
    provider: existing?.provider ?? "", purpose: existing?.purpose ?? "", dataUsed: existing?.dataUsed ?? "",
    owner: existing?.owner.id ?? access.memberId, links: initialLinks(existing),
    status: d?.status ?? statuses[kind][0], obligationKind: d?.obligationKind ?? "",
    owedTo: d?.owedTo ?? "", sourceUrl: d?.sourceUrl ?? "", exclusionReason: d?.exclusionReason ?? "",
    model: d?.model ?? "", organisationRole: d?.organisationRole ?? "",
    personalData: d?.personalData == null ? "" : d.personalData ? "yes" : "no",
    affectedPeople: d?.affectedPeople ?? "", oversight: d?.oversight ?? "",
    riskCategory: existing?.riskCategory ?? "not_assessed",
    riskReason: d?.riskReason ?? "", lastReviewed: d?.lastReviewed ?? "", nextReview: d?.nextReview ?? "",
  };
}
type RecordValues = ReturnType<typeof recordValues>;

export default function Editor({ access, kind, existing: opened, onSaved, onClose, onAccessChange }: {
  access: WorkspaceAccess; kind: Kind; existing: Revision | null;
  onSaved: (id: string) => void; onClose: () => void; onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation(undefined, { keyPrefix: "governance" });
  const { t: g } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const { t: c } = useTranslation("common");
  const ai = kind === "ai_system";
  // The record as the form opened it: a background refresh must not move the revision a save is made on.
  const [existing, setExisting] = useState(opened);
  const initial = recordValues(existing, kind, access);
  const [draft, setDraft] = useState(initial);
  const [requestId, setRequestId] = useState(() => createRequestId("governance"));
  const [submitted, setSubmitted] = useState(false);
  const retired = draft.status === "retired";
  const excluded = draft.status === "not_applicable";
  const contractual = draft.obligationKind === "contractual";
  const personal = draft.personalData === "yes";
  const ids = (links: Revision["links"]) => links.map(link => link.id);
  const client = useQueryClient();
  const mutation = useMutation({
    mutationFn: async () => {
      try {
        return await save(access, existing?.id, {
          workspaceId: access.workspaceId, memberId: access.memberId, kind, requestId,
          expectedRevision: existing?.revision, ownerMemberId: draft.owner, title: draft.title,
          linkedIds: ids(ai ? draft.links.risks : draft.links.controls),
          targets: {
            controls: ai ? ids(draft.links.controls) : [], risks: ai ? [] : ids(draft.links.risks),
            policies: ai ? [] : ids(draft.links.policies), vendors: ai || contractual ? ids(draft.links.vendors) : [],
            activities: ai && personal ? ids(draft.links.activities) : [],
          },
          details: {
            status: draft.status, lastReviewed: draft.lastReviewed || null, nextReview: retired ? null : draft.nextReview,
            ...(ai ? {
              organisationRole: draft.organisationRole, model: draft.model, personalData: personal,
              affectedPeople: draft.affectedPeople, riskReason: draft.riskReason, oversight: draft.oversight,
            } : {
              obligationKind: draft.obligationKind, owedTo: draft.owedTo, sourceUrl: draft.sourceUrl || null,
              exclusionReason: excluded ? draft.exclusionReason : null,
            }),
          },
          ...(ai ? { provider: draft.provider, purpose: draft.purpose, riskCategory: draft.riskCategory, dataUsed: draft.dataUsed }
            : { source: draft.source, requirement: draft.requirement }),
        });
      } catch (failure: unknown) {
        if (existing && apiErrorCode(failure) === "revision_changed") {
          const { items: [latest] } = await client.fetchQuery({ ...records(access, kind, 1, "", existing.id), staleTime: 0 });
          if (!latest || latest.revision <= existing.revision) throw new Error("The newer revision could not be read");
          setExisting(latest);
        }
        throw failure;
      }
    },
  });
  const busy = mutation.isPending;
  const conflict = apiErrorCode(mutation.error) === "revision_changed";
  const text = (key: TextKey | "sourceUrl", label = g(key)): SavedField<RecordValues> => ({ key, label, show: shown => shown[key] || c("status.notSet") });
  const choice = (key: "status" | "obligationKind" | "organisationRole" | "personalData" | "riskCategory"): SavedField<RecordValues> =>
    ({ key, label: g(key), show: shown => (shown[key] ? g(shown[key], { defaultValue: shown[key] }) : c("status.notSet")) });
  const day = (key: "lastReviewed" | "nextReview"): SavedField<RecordValues> =>
    ({ key, label: g(key), show: shown => (shown[key] ? <DateText value={shown[key]} /> : c("status.notSet")) });
  const changedFields: SavedField<RecordValues>[] = [
    text("title", t("name_" + kind)), choice("status"),
    ...(ai ? [
      choice("organisationRole"), text("purpose"), text("provider", t("provider")), text("model"), text("dataUsed"),
      choice("personalData"), text("affectedPeople"), choice("riskCategory"), text("riskReason"), text("oversight"),
    ] : [
      choice("obligationKind"), text("exclusionReason"), text("source", t("source")), text("sourceUrl"), text("owedTo"),
      text("requirement", t("requirement")),
    ]),
    {
      key: "owner", label: t("owner"),
      show: shown => (existing?.owner.id === shown.owner ? <Person person={existing.owner} inline /> : null),
    },
    day("lastReviewed"), day("nextReview"),
    {
      key: "links", label: g("links"),
      show: shown => {
        const titles = Object.values(shown.links).flat().map(link => link.title);
        return titles.length > 0 ? new Intl.ListFormat(i18n.language).format(titles) : c("status.notSet");
      },
    },
  ];
  const newer = useNewerRecord<RecordValues>({
    record: existing ?? undefined,
    valuesOf: () => initial,
    draft,
    fields: changedFields,
    apply: merged => { setDraft(merged); setRequestId(createRequestId("governance")); },
    isBusy: busy,
    hasError: mutation.isError && !conflict,
    resend: submit,
  });
  function change(update: Partial<typeof draft>) {
    setDraft(prev => ({ ...prev, ...update }));
    setRequestId(createRequestId("governance"));
    mutation.reset();
  }
  const required: TextKey[] = ai ? ["title", "provider", "model", "purpose", "dataUsed", "affectedPeople", "oversight", "riskReason"]
    : ["title", "source", "requirement", "owedTo"];
  if (excluded) required.push("exclusionReason");
  const invalid = (key: TextKey) => !isValidText(trimProgramText(draft[key]), short.includes(key) ? TITLE_MAX : TEXT_MAX);
  const badLink = Boolean(draft.sourceUrl && !safeSource(draft.sourceUrl));
  const badDates = draft.lastReviewed > new Date().toISOString().slice(0, 10)
    || (!retired && Boolean(draft.nextReview) && draft.nextReview <= draft.lastReviewed);
  function submit() {
    setSubmitted(true);
    if (busy || badLink || badDates || !draft.owner || (!retired && !draft.nextReview)
      || (ai ? !draft.organisationRole || !draft.personalData : !draft.obligationKind) || required.some(invalid)
      || Object.values(draft.links).some(items => items.length > LINKED_ITEMS_MAX)) return;
    newer.onSave();
    mutation.mutate(undefined, { onSuccess: onSaved });
  }
  const error = (message: string) => submitted ? { type: "error" as const, message } : undefined;
  function field(key: TextKey, label = g(key), description?: string) {
    const max = short.includes(key) ? TITLE_MAX : TEXT_MAX;
    const props = { label, description, value: draft[key], isDisabled: busy, isRequired: true,
      onChange: (value: string) => change({ [key]: value }),
      status: invalid(key) ? error(draft[key].trim() ? t("invalid", { max }) : t("required")) : undefined };
    return max === TEXT_MAX ? <TextArea rows={3} {...props} /> : <TextInput {...props} />;
  }
  function select(key: "obligationKind" | "status" | "organisationRole" | "riskCategory" | "personalData", options: readonly string[]) {
    const choices = options.map(value => ({ value, label: g(value) }));
    const stored = initial[key];
    if (stored && !options.includes(stored)) {
      choices.unshift({ value: stored, label: stored });
    }
    const placeholder = key === "organisationRole" ? g("chooseRole")
      : key === "obligationKind" ? g("chooseType") : undefined;
    return <Selector label={g(key)} value={draft[key] || undefined} placeholder={placeholder} isDisabled={busy} isRequired
      options={choices} onChange={value => change({ [key]: value })}
      status={!draft[key] ? error(t("required")) : undefined} />;
  }
  return (
    <FormDrawer isOpen size="wide" title={t((existing ? "edit_" : "add_") + kind)}
      onClose={onClose} onSubmit={submit} isSubmitting={busy} isDirty={JSON.stringify(initial) !== JSON.stringify(draft)}
      submitLabel={existing ? t("save") : t("add_" + kind)}
      error={mutation.error instanceof ApiError && mutation.error.status === 404 ? t("unavailable")
        : mutation.isError && !conflict ? t("failed") : undefined}>
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <FormSection title={t("basics")}>
        {field("title", t("name_" + kind))}
        <FieldPair>
          {ai ? select("organisationRole", ["provider", "deployer", "both"])
            : select("obligationKind", ["legal", "regulatory", "contractual", "other"])}
          {select("status", statuses[kind])}
        </FieldPair>
        {excluded && field("exclusionReason")}
        {ai ? <>
          {field("purpose")}
          <FieldPair>{field("provider", t("provider"))}{field("model")}</FieldPair>
        </> : <>
          {field("source", t("source"), g("sourceHelp"))}
          <TextInput label={g("sourceUrl")} isOptional isDisabled={busy} value={draft.sourceUrl}
            onChange={sourceUrl => change({ sourceUrl })} status={badLink ? error(g("invalidUrl")) : undefined} />
          {field("owedTo")}
          {field("requirement", t("requirement"), g("requirementHelp"))}
        </>}
      </FormSection>
      {ai && <>
        <FormSection title={g("data")}>
          {field("dataUsed")}
          {select("personalData", ["yes", "no"])}
          {field("affectedPeople")}
        </FormSection>
        <FormSection title={g("classification")} description={g("riskHelp")}>
          {select("riskCategory", levels)}
          {field("riskReason")}
          {field("oversight")}
        </FormSection>
      </>}
      <FormSection title={g("schedule")}>
        <PersonPicker access={access} role="operator" label={t("owner")} isRequired isDisabled={busy}
          value={draft.owner} knownPeople={existing ? [existing.owner] : []} onChange={owner => change({ owner })}
          onAuthFailure={onAccessChange} status={!draft.owner ? error(t("required")) : undefined} />
        <FieldPair>
          <DateField label={g("lastReviewed")} isOptional value={toDateValue(draft.lastReviewed)} isDisabled={busy}
            onChange={day => change({ lastReviewed: day ?? "" })} status={badDates ? error(g("invalidDate")) : undefined} />
          {!retired && <DateField label={g("nextReview")} isRequired value={toDateValue(draft.nextReview)} isDisabled={busy}
            onChange={day => change({ nextReview: day ?? "" })} status={!draft.nextReview ? error(t("required")) : undefined} />}
        </FieldPair>
      </FormSection>
      <FormSection title={g("links")}>
        <RelatedFields access={access} busy={busy} links={draft.links} ai={ai} personal={personal} contractual={contractual}
          onChange={links => change({ links })} onAccessChange={onAccessChange} />
      </FormSection>
    </FormDrawer>
  );
}
