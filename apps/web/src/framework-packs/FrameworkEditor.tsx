import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { Button } from "@astryxdesign/core/Button";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { ApiError, isAuthError } from "../shared/apiError";
import { FRAMEWORK_EDITION_MAX, ID_MAX, TITLE_MAX, TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { starterKeys } from "../starter-controls/queries";
import { useActionToast } from "../ui/feedback";
import { Actions } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { choices, controlOptions, editorKey, itemProblems, loadVersion, newVersion, saveVersion, slug,
  type Document, type Item, type Version } from "./editor";
import { packHref } from "./pack-display";
import { packKeys } from "./queries";
import { EmptyState } from "../ui/states";

type Props = {
  access: WorkspaceAccess;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
};

function failureMessage(error: unknown) {
  if (error instanceof ApiError) {
    if (error.code === "framework_id_taken") return translate("thisFrameworkIDIsTakenChooseAnotherID");
    if (error.code === "stale_revision") return translate("theFrameworkChangedReopenTheEditorToLoad");
    if (error.code === "pack_edition_exists") return translate("thisEditionAlreadyExistsChooseANewEdition");
    if (error.code === "control_retired") return translate("aMappedControlWasRetiredRemoveItBefore");
    if (error.status === 400) return translate("checkTheNamesIDsSectionAssignmentsAndNotes");
    if (error.status === 404) return translate("aSelectedControlIsUnavailableCheckYourMappings");
  }
  return translate("couldNotSaveTheFrameworkYourEditsAre");
}

const status = (message?: string) => message ? { type: "error" as const, message } : undefined;

export function FrameworkEditor({ access, onClose, onAccessChange }: Props) {
  const { t } = useTranslation("controls-frameworks");
  const client = useQueryClient();
  const toast = useActionToast();
  const form = useRef<HTMLFormElement>(null);
  const [source, setSource] = useState("@new");
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const lastRequest = useRef<{ body: string; id: string } | null>(null);
  const [initial, setInitial] = useState<Version>();
  const [edited, setEdited] = useState<Document>();
  // Row positions keep children attached while a section ID is being rewritten.
  const [parents, setParents] = useState<(number | null)[]>([]);
  const [index, setIndex] = useState(0);
  const [error, setError] = useState("");
  /** What the last refused press asked for: a draft needs a name and an ID, publishing needs every field. */
  const [checked, setChecked] = useState<"draft" | "publish" | null>(null);
  const [blurred, setBlurred] = useState<string[]>([]);
  const catalogue = useQuery({
    queryKey: editorKey(access), queryFn: ({ signal }) => choices(access, signal),
    enabled: !initial, retry: false, gcTime: 0,
  });
  const version = useQuery({
    queryKey: editorKey(access, source), queryFn: ({ signal }) => loadVersion(access, source, signal),
    enabled: !initial && source !== "@new", retry: false, gcTime: 0,
  });
  const controls = useQuery({
    queryKey: [...packKeys.all(access), "editor-controls"], queryFn: ({ signal }) => controlOptions(access, signal),
    enabled: Boolean(initial), retry: false, gcTime: 0,
  });
  const save = useMutation({
    mutationFn: ({ value, publish, discard = false }: { value: Version; publish: boolean; discard?: boolean }) => {
      const body = JSON.stringify([value, publish, discard]);
      if (lastRequest.current?.body !== body) lastRequest.current = { body, id: createRequestId() };
      return saveVersion(access, value, publish, discard, lastRequest.current.id);
    },
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange(failure);
      setError(failureMessage(failure));
    },
    onSuccess: (_, { value, publish, discard }) => {
      const { name, framework, edition } = value.document;
      const keys: (readonly unknown[])[] = [editorKey(access), editorKey(access, framework)];
      if (publish) {
        keys.push(packKeys.list(access), packKeys.activation(access), starterKeys.library(access), connectorCoverageKeys.view(access));
        if (value.baseEdition) keys.push(packKeys.gaps(access, { origin: "custom", framework, edition: value.baseEdition }));
      }
      for (const queryKey of keys) void client.invalidateQueries({ queryKey, exact: true });
      onClose();
      if (publish) toast.done(t("recordPublished", { value: name }), { href: packHref({ origin: "custom", framework, edition }) });
      else if (discard) toast.done(t("draftDiscardedFor1", { value: name }));
      else toast.done(t("draftSavedFor1", { value: name }));
    },
  });

  const doc = edited ?? initial?.document;
  if (!initial || !doc) {
    const draft = catalogue.data?.find((choice) => choice.framework === source && choice.draft);
    const loading = catalogue.isFetching || (source !== "@new" && version.isFetching);
    const failed = catalogue.isError ? catalogue : source !== "@new" && version.isError ? version : undefined;
    if (confirmDiscard && draft && version.data) {
      const value = version.data;
      return (
        <FormDrawer title={t("discardSharedDraft")} size="wide" stepKey="discard" onClose={onClose}
          isDirty={false} isSubmitting={save.isPending} submitLabel={t("discardDraft")} error={error || undefined}
          onBack={() => { setConfirmDiscard(false); setError(""); }}
          onSubmit={() => save.mutate({ value, publish: false, discard: true })}>
          <Text>{t("discardForEveryone", { name: draft.name })}</Text>
        </FormDrawer>
      );
    }
    return (
      <FormDrawer title={t("customFrameworks")} size="wide" onClose={onClose} stepKey="choose"
        isDirty={false} isSubmitting={false} submitLabel={t("continue")}
        isSubmitDisabled={loading || Boolean(failed) || (source !== "@new" && !version.data)}
        secondaryActions={draft && version.data && !loading && !failed
          ? <Button label={t("discardDraft")} variant="secondary" onClick={() => setConfirmDiscard(true)} /> : undefined}
        error={failed ? t("couldNotLoadCustomFrameworks") : undefined}
        onSubmit={() => {
          const selected = source === "@new" ? newVersion() : version.data;
          if (!selected) return;
          const positions = new Map(selected.document.items.map((item, i) => [item.identifier, i]));
          setParents(selected.document.items.map((item) => item.parent === null ? null : positions.get(item.parent) ?? null));
          setInitial(selected);
        }}>
        <Selector label={t("framework")} labelTooltip={t("createAFrameworkResumeASharedDraftOr")} value={source} onChange={(value) => setSource(value ?? "@new")}
          options={[{ value: "@new", label: t("createCustomFramework") }, ...(catalogue.data ?? []).map((choice) => ({
            value: choice.framework, label: t(choice.draft ? "resumeDraft" : "newVersion", { name: choice.name }),
          }))]} hasSearch />
        {loading && <Text>{t("loadingCustomFrameworks")}</Text>}
        {!loading && !failed && !catalogue.data?.length && <EmptyState variant="first-use">{t("noCustomFrameworksYet")}</EmptyState>}
        {failed && <Button label={t("retry")} variant="secondary" onClick={() => void failed.refetch()} />}
      </FormDrawer>
    );
  }

  const busy = save.isPending;
  const item = doc.items[index];
  const parentPosition = parents[index] ?? null;
  const problems = itemProblems(doc.items);
  const basic = {
    framework: slug(doc.framework, ID_MAX) ? undefined : t("enterAFrameworkIDOfUpTo1", { value: ID_MAX }),
    name: doc.name.trim() && doc.name.length <= TITLE_MAX ? undefined : t("enterANameOfUpTo1Characters", { value: formatCount(TITLE_MAX) }),
  };
  const fields = {
    ...basic,
    edition: slug(doc.edition, FRAMEWORK_EDITION_MAX) && doc.edition !== initial.baseEdition ? undefined : t("enterANewEditionOfUpTo1", { value: FRAMEWORK_EDITION_MAX }),
    sourceNote: doc.sourceNote.trim() && doc.sourceNote.length <= TEXT_MAX ? undefined : t("enterASourceNoteOfUpTo1", { value: TEXT_MAX }),
    licenceNote: doc.licenceNote.trim() && doc.licenceNote.length <= TEXT_MAX ? undefined : t("enterALicenceNoteOfUpTo1", { value: TEXT_MAX }),
  };
  function check(field: string, problem: string | undefined, stopsDraft: boolean) {
    return {
      status: status(checked === "publish" || (checked === "draft" && stopsDraft) || blurred.includes(field) ? problem : undefined),
      onBlur: () => setBlurred((current) => current.includes(field) ? current : [...current, field]),
    };
  }
  const change = (patch: Partial<Document>) => {
    setEdited({ ...doc, ...patch });
    setError("");
  };
  const update = (patch: Partial<Item>) => {
    if (!item) return;
    change({ items: doc.items.map((row, i) => i === index ? { ...row, ...patch } : row) });
  };
  const add = (section: boolean) => {
    setParents([...parents, section ? null : item?.section ? index : parentPosition]);
    setIndex(doc.items.length);
    change({ items: [...doc.items, {
      identifier: "", title: "", description: null, section, controlIds: [], parent: null,
    }] });
  };
  const submit = (publish: boolean) => {
    if (busy) return;
    const invalid = problems.findIndex((problem, i) => publish ? Object.values(problem).some(Boolean)
      : doc.items[i]!.identifier.length > ID_MAX || doc.items[i]!.title.length > TITLE_MAX || Boolean(problem.description));
    const oversized = doc.edition.length > FRAMEWORK_EDITION_MAX || doc.sourceNote.length > TEXT_MAX || doc.licenceNote.length > TEXT_MAX;
    if (Object.values(publish ? fields : basic).some(Boolean) || oversized || invalid >= 0) {
      setChecked(publish ? "publish" : "draft");
      if (invalid >= 0) setIndex(invalid);
      setError("");
      requestAnimationFrame(() => form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus());
      return;
    }
    if (publish && !doc.items.some((row) => !row.section)) {
      setError(t("addAtLeastOneRequirementBeforePublishing"));
      return;
    }
    const invalidParent = parents.find((position) => position !== null && problems[position]?.identifier);
    if (invalidParent != null) {
      // Only the parent's ID stops this draft: mark that field, not what publishing asks for.
      setBlurred((current) => [...current, "id" + invalidParent]);
      setIndex(invalidParent);
      setError(t("giveTheParentAUniqueIDBeforeSaving"));
      return;
    }
    const items = doc.items.map((row, i) => {
      const position = parents[i];
      return { ...row, parent: position == null ? null : doc.items[position]?.identifier ?? null };
    });
    save.mutate({ value: { ...initial, document: { ...doc, items } }, publish });
  };
  const options = controls.data ?? [];
  const missing = item?.controlIds.filter((id) => !options.some((option) => option.value === id)) ?? [];
  const hasChildren = parents.includes(index);
  return (
    <FormDrawer title={initial.baseEdition ? t("publishANewVersion") : t("customFramework")} size="wide"
      stepKey="edit" formRef={form} onBack={!edited ? () => { setInitial(undefined); setIndex(0); setBlurred([]); setChecked(null); setError(""); } : undefined} onClose={onClose} isDirty={Boolean(edited)} error={error || undefined}
      isSubmitting={busy && Boolean(save.variables?.publish)} isSecondarySubmitting={busy && !save.variables?.publish}
      secondaryActions={<Button variant="secondary" label={t("saveDraft")} isDisabled={busy}
        isLoading={busy && !save.variables?.publish} onClick={() => submit(false)} />}
      onSubmit={() => submit(true)} submitLabel={t("publishVersion")}>
      <FormSection title={t("basics")} description={initial.baseEdition ? t("editingACopyOfEdition1PublishingKeeps", { value: initial.baseEdition }) : t("useYourOwnWordsPublishingActivatesThisEdition")}>
        <TextInput label={t("frameworkName")} value={doc.name} isDisabled={busy}
          {...check("name", fields.name, true)} onChange={(name) => change({ name })} />
        <FieldPair>
          <TextInput label={t("frameworkID")} value={doc.framework} labelTooltip={translate("useLowercaseLettersAndDigitsSeparatedByOr")} isDisabled={busy || source !== "@new"}
            {...check("framework", fields.framework, true)} onChange={(framework) => change({ framework })} />
          <TextInput label={t("edition")} value={doc.edition} labelTooltip={translate("useLowercaseLettersAndDigitsSeparatedByOr")} isDisabled={busy}
            {...check("edition", fields.edition, doc.edition.length > FRAMEWORK_EDITION_MAX)} onChange={(edition) => change({ edition })} />
        </FieldPair>
      </FormSection>
      <FormSection title={t("sourceAndLicence")}>
        <TextArea label={t("sourceNote")} value={doc.sourceNote} isDisabled={busy}
          {...check("sourceNote", fields.sourceNote, doc.sourceNote.length > TEXT_MAX)} onChange={(sourceNote) => change({ sourceNote })} />
        <TextArea label={t("licenceNote")} value={doc.licenceNote} isDisabled={busy}
          {...check("licenceNote", fields.licenceNote, doc.licenceNote.length > TEXT_MAX)} onChange={(licenceNote) => change({ licenceNote })} />
      </FormSection>
      <FormSection title={t("outline")}>
        <Actions>
          <Button label={t("addSection")} variant="secondary" isDisabled={busy} onClick={() => add(true)} />
          <Button label={t("addRequirement")} variant="secondary" isDisabled={busy} onClick={() => add(false)} />
        </Actions>
        {item && <>
          <Selector label={t("sectionsAndRequirements")} hasSearch value={String(index)} isDisabled={busy}
            options={doc.items.map((row, i) => ({ value: String(i),
              label: t("titleOfEntry", { type: row.section ? t("section") : t("requirement"), id: row.identifier || formatCount(i + 1), title: row.title || t("untitled") }) }))}
            onChange={(value) => setIndex(Number(value))} />
          <TextInput label={item.section ? t("sectionID") : t("requirementID")} value={item.identifier} isDisabled={busy}
            {...check("id" + index, problems[index]?.identifier, item.identifier.length > ID_MAX)} onChange={(identifier) => update({ identifier })} />
          <TextInput label={t("title")} value={item.title} isDisabled={busy}
            {...check("title" + index, problems[index]?.title, item.title.length > TITLE_MAX)} onChange={(title) => update({ title })} />
          <TextArea label={t("description")} value={item.description ?? ""}
            {...check("description" + index, problems[index]?.description, true)} isOptional isDisabled={busy}
            onChange={(description) => update({ description: description || null })} />
          {!item.section && <>
            <Selector label={t("section")} value={parentPosition === null ? null : String(parentPosition)}
              hasClear isOptional isDisabled={busy}
              options={doc.items.flatMap((row, i) => row.section || i === parentPosition ? [{
                value: String(i), label: [row.identifier, row.title].filter(Boolean).join(" ") || t("section1", { value: i + 1 }),
              }] : [])} onChange={(parent) => {
                setParents(parents.map((position, i) => i === index ? (parent === null ? null : Number(parent)) : position));
                change({});
              }} />
            <MultiSelector label={t("mappedControls")} value={item.controlIds} hasSearch hasClear isOptional
              options={[...options, ...missing.map((value) => ({ value, label: t("unavailableControl") }))]}
              triggerDisplay="labels" isDisabled={busy || !controls.data} onChange={(controlIds) => update({ controlIds })} />
            {controls.isError && <Button label={t("retryLoadingControls")} variant="secondary" onClick={() => void controls.refetch()} />}
            {controls.isSuccess && !options.length && <Text>{t("noControlsAvailableToMap")}</Text>}
            {controls.isPending && <Text>{t("loadingControlsText")}</Text>}
          </>}
          {hasChildren && <Text>{t("removingThisItemMovesItsChildrenUpOne")}</Text>}
          <Button label={item.section ? t("removeSection") : t("removeRequirement")} variant="secondary" isDisabled={busy}
            onClick={() => {
              setParents(parents.filter((_, i) => i !== index).map((position) => {
                const next = position === index ? parentPosition : position;
                return next !== null && next > index ? next - 1 : next;
              }));
              change({ items: doc.items.filter((_, i) => i !== index) });
              setIndex(Math.max(0, index - 1));
            }} />
        </>}
      </FormSection>
    </FormDrawer>
  );
}
