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
import type { SavedChange } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { starterKeys } from "../starter-controls/queries";
import { useActionToast } from "../ui/feedback";
import { Actions } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { choices, controlOptions, editorKey, itemProblems, loadVersion, newVersion, saveVersion, slug, withParentIds,
  type Document, type Item, type Version } from "./editor";
import { packHref } from "./pack-display";
import { parentPositions, type Outline } from "./mergeOutline";
import { entryTitle, mergeVersion, type MergedVersion } from "./mergeVersion";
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
    if (error.code === "pack_edition_exists") return translate("thisEditionAlreadyExistsChooseANewEdition");
    if (error.code === "control_retired") return translate("aMappedControlWasRetiredRemoveItBefore");
    if (error.status === 400) return translate("checkTheNamesIDsSectionAssignmentsAndNotes");
    if (error.status === 404) return translate("aSelectedControlIsUnavailableCheckYourMappings");
  }
  return translate("couldNotSaveTheFrameworkYourEditsAre");
}

/** What a colleague left behind while the form was open. `merged` is absent when they discarded the draft. */
type Newer = { saved: Version; isDraft: boolean; merged?: MergedVersion };

/** The version changed under the open form, so nothing was saved. */
class VersionChangedError extends Error {
  constructor(readonly newer: Newer) {
    super("The framework changed since the editor opened");
    this.name = "VersionChangedError";
  }
}

/** The draft to discard is gone because a colleague published it. */
class DraftPublishedError extends Error {
  constructor(readonly edition: string) {
    super("The draft was published before it was discarded");
    this.name = "DraftPublishedError";
  }
}

const isRefusedWith = (failure: unknown, code: string) => failure instanceof ApiError && failure.code === code;
const isNotFound = (failure: unknown) => failure instanceof ApiError && failure.status === 404;

type Save = { value: Version; publish: boolean; discard?: boolean; outline?: Outline };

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
  // Which entry of `initial` each row came from, so a colleague's newer version can be merged row by row.
  const [origins, setOrigins] = useState<(number | null)[]>([]);
  const [changes, setChanges] = useState<readonly SavedChange[]>([]);
  const [isOutdated, setIsOutdated] = useState(false);
  /** The form holds a saved draft, not a copy of the published edition. */
  const [isDraft, setIsDraft] = useState(false);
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
    mutationFn: async ({ value, publish, discard = false, outline }: Save): Promise<{ levelEnded: boolean }> => {
      const send = (version: Version) => {
        const body = JSON.stringify([version, publish, discard]);
        if (lastRequest.current?.body !== body) lastRequest.current = { body, id: createRequestId() };
        return saveVersion(access, version, publish, discard, lastRequest.current.id);
      };
      try {
        return await send(value);
      } catch (failure) {
        if (discard && isNotFound(failure)) {
          const published = await publishedEdition();
          if (published !== null && published !== value.baseEdition) throw new DraftPublishedError(published);
          // A colleague discarded the draft first, which is what this person asked for.
          return { levelEnded: false };
        }
        const isStale = isRefusedWith(failure, "stale_revision") || (source !== "@new" && isRefusedWith(failure, "framework_id_taken"));
        if (!isStale || !initial || !outline) throw failure;
        const newer = await newerVersion(initial, value.document, outline);
        if (!newer.merged || newer.merged.changes.length > 0) throw new VersionChangedError(newer);
        // The newer version differs in nothing this form shows, so the save goes out once more on it.
        return await send({ ...newer.saved, document: withParentIds(newer.merged.document, newer.merged.outline.parents) });
      }
    },
    onError: (failure, { discard }) => {
      if (failure instanceof VersionChangedError) {
        showNewer(failure.newer);
        return;
      }
      if (failure instanceof DraftPublishedError) {
        setConfirmDiscard(false);
        setError(t("draftPublishedMeanwhile", { edition: failure.edition }));
        for (const queryKey of [editorKey(access), editorKey(access, source), packKeys.list(access), packKeys.activation(access)]) {
          void client.invalidateQueries({ queryKey, exact: true });
        }
        return;
      }
      if (isAuthError(failure)) onAccessChange(failure);
      if (discard && isRefusedWith(failure, "stale_revision")) {
        setIsOutdated(true);
        for (const queryKey of [editorKey(access), editorKey(access, source)]) void client.invalidateQueries({ queryKey, exact: true });
        return;
      }
      setError(failureMessage(failure));
    },
    onSuccess: ({ levelEnded }, { value, publish, discard }) => {
      const { name, framework, edition } = value.document;
      const keys: (readonly unknown[])[] = [editorKey(access), editorKey(access, framework)];
      if (publish) {
        keys.push(packKeys.list(access), packKeys.activation(access), starterKeys.library(access), connectorCoverageKeys.view(access));
        if (value.baseEdition) keys.push(packKeys.gaps(access, { origin: "custom", framework, edition: value.baseEdition }));
      }
      for (const queryKey of keys) void client.invalidateQueries({ queryKey, exact: true });
      onClose();
      if (publish) toast.done([t("recordPublished", { value: name }), levelEnded && t("frameworkLevel.ended")].filter(Boolean).join(" "), { href: packHref({ origin: "custom", framework, edition }) });
      else if (discard) toast.done(t("draftDiscardedFor1", { value: name }));
      else toast.done(t("draftSavedFor1", { value: name }));
    },
  });

  /** The edition of this framework that is published now, or `null` when there is none. */
  async function publishedEdition(): Promise<string | null> {
    try {
      return (await loadVersion(access, source, withRequestTimeout())).baseEdition;
    } catch (failure) {
      if (isNotFound(failure)) return null;
      throw failure;
    }
  }

  /** Reads what a colleague saved and merges it into the form. */
  async function newerVersion(opened: Version, document: Document, outline: Outline): Promise<Newer> {
    const signal = withRequestTimeout();
    const hasDraft = (await choices(access, signal)).some((choice) => choice.framework === source && choice.draft);
    try {
      const saved = await loadVersion(access, source, signal);
      // Discarding a draft leaves the published edition it started from; the person's own text is all that is left of it.
      if (isDraft && !hasDraft && saved.baseEdition === opened.baseEdition) {
        return { saved: { ...saved, document: opened.document }, isDraft: false };
      }
      return { saved, isDraft: hasDraft, merged: mergeVersion(t, opened, saved, document, outline) };
    } catch (failure) {
      if (!isNotFound(failure)) throw failure;
      return { saved: { revision: 0, baseEdition: null, document: opened.document }, isDraft: false };
    }
  }

  function showNewer({ saved, isDraft: hasDraft, merged }: Newer) {
    setInitial(saved);
    setIsDraft(hasDraft);
    if (!merged) {
      // The draft is saved nowhere now, so closing the form asks first, also when nothing was typed yet.
      setEdited((current) => current ?? saved.document);
      setError(t("draftDiscardedMeanwhile"));
      return;
    }
    setEdited(merged.document);
    setParents(merged.outline.parents);
    setOrigins(merged.outline.origins);
    setChanges(merged.changes);
    setIndex(merged.firstConflict ?? merged.positions[index] ?? 0);
    // Rows moved, so a field that was left before has another name now. A new publication asks for another edition.
    setBlurred(saved.baseEdition !== initial?.baseEdition ? ["edition"] : []);
  }

  const doc = edited ?? initial?.document;
  if (!initial || !doc) {
    const draft = catalogue.data?.find((choice) => choice.framework === source && choice.draft);
    const loading = catalogue.isFetching || (source !== "@new" && version.isFetching);
    const failed = catalogue.isError ? catalogue : source !== "@new" && version.isError ? version : undefined;
    if (confirmDiscard && draft && version.data) {
      const value = version.data;
      return (
        <FormDrawer title={t("discardSharedDraft")} size="wide" stepKey="discard" onClose={onClose}
          isDirty={false} isSubmitting={save.isPending} isSubmitDisabled={isOutdated} submitLabel={t("discardDraft")}
          error={isOutdated ? t("shell-home:savedChanges.decideAgain") : error || undefined}
          onBack={() => { setConfirmDiscard(false); setIsOutdated(false); setError(""); }}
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
        error={failed ? t("couldNotLoadCustomFrameworks") : error || undefined}
        onSubmit={() => {
          const selected = source === "@new" ? newVersion() : version.data;
          if (!selected) return;
          setParents(parentPositions(selected.document.items));
          setOrigins(selected.document.items.map((_, i) => i));
          setIsDraft(Boolean(draft));
          setError("");
          setInitial(selected);
        }}>
        <Selector label={t("framework")} value={source} onChange={(value) => { setSource(value ?? "@new"); setError(""); }}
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
    setOrigins([...origins, null]);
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
    setChanges([]);
    setError("");
    save.mutate({ value: { ...initial, document: withParentIds(doc, parents) }, publish, outline: { items: doc.items, parents, origins } });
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
      {changes.length > 0 && <SavedChangesNotice changes={changes} />}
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
              label: entryTitle(t, row, i) }))}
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
              setOrigins(origins.filter((_, i) => i !== index));
              change({ items: doc.items.filter((_, i) => i !== index) });
              setIndex(Math.max(0, index - 1));
            }} />
        </>}
      </FormSection>
    </FormDrawer>
  );
}
