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
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { choices, controlOptions, editorKey, itemProblems, loadVersion, newVersion, saveVersion, slug,
  type Document, type Item, type Version } from "./editor";
import { packHref } from "./pack-display";
import { packKeys } from "./queries";

type Props = {
  access: WorkspaceAccess;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
};

function failureMessage(error: unknown) {
  if (error instanceof ApiError) {
    if (error.code === "framework_id_taken") return "This framework ID is taken. Choose another ID or open the existing framework.";
    if (error.code === "stale_revision") return "The framework changed. Reopen the editor to load the latest version.";
    if (error.code === "pack_edition_exists") return "This edition already exists. Choose a new edition.";
    if (error.code === "control_retired") return "A mapped control was retired. Remove it before saving.";
    if (error.status === 400) return "Check the names, IDs, section assignments and notes.";
    if (error.status === 404) return "A selected control is unavailable. Check your mappings.";
  }
  return "Could not save the framework. Your edits are still here.";
}

const slugHelp = "Use lowercase letters and digits, separated by . _ or -.";
const status = (message?: string) => message ? { type: "error" as const, message } : undefined;

export function FrameworkEditor({ access, onClose, onAccessChange }: Props) {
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
  const [checked, setChecked] = useState(false);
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
        keys.push(packKeys.list(access), starterKeys.library(access), connectorCoverageKeys.view(access));
        if (value.baseEdition) keys.push(packKeys.gaps(access, { origin: "custom", framework, edition: value.baseEdition }));
      }
      for (const queryKey of keys) void client.invalidateQueries({ queryKey, exact: true });
      onClose();
      if (publish) toast.done(`${name} published.`, { href: packHref({ origin: "custom", framework, edition }) });
      else if (discard) toast.done(`Draft discarded for ${name}.`);
      else toast.done(`Draft saved for ${name}.`);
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
        <FormDrawer title="Discard shared draft?" size="wide" stepKey="discard" onClose={onClose}
          isDirty={false} isSubmitting={save.isPending} submitLabel="Discard draft" error={error || undefined}
          onBack={() => { setConfirmDiscard(false); setError(""); }}
          onSubmit={() => save.mutate({ value, publish: false, discard: true })}>
          <Text>Everyone will lose the saved draft of {draft.name}. Published editions will stay available.</Text>
        </FormDrawer>
      );
    }
    return (
      <FormDrawer title="Custom frameworks" size="wide" onClose={onClose} stepKey="choose"
        subtitle="Create a framework, resume a shared draft or start from the latest custom edition."
        isDirty={false} isSubmitting={false} submitLabel="Continue"
        isSubmitDisabled={loading || Boolean(failed) || (source !== "@new" && !version.data)}
        secondaryActions={draft && version.data && !loading && !failed
          ? <Button label="Discard draft" variant="secondary" onClick={() => setConfirmDiscard(true)} /> : undefined}
        error={failed ? "Could not load custom frameworks." : undefined}
        onSubmit={() => {
          const selected = source === "@new" ? newVersion() : version.data;
          if (!selected) return;
          const positions = new Map(selected.document.items.map((item, i) => [item.identifier, i]));
          setParents(selected.document.items.map((item) => item.parent === null ? null : positions.get(item.parent) ?? null));
          setInitial(selected);
        }}>
        <Selector label="Framework" value={source} onChange={(value) => setSource(value ?? "@new")}
          options={[{ value: "@new", label: "Create custom framework" }, ...(catalogue.data ?? []).map((choice) => ({
            value: choice.framework, label: (choice.draft ? "Resume draft · " : "New version · ") + choice.name,
          }))]} hasSearch />
        {loading && <Text>Loading custom frameworks…</Text>}
        {!loading && !failed && !catalogue.data?.length && <Text>No custom frameworks yet.</Text>}
        {failed && <Button label="Retry" variant="secondary" onClick={() => void failed.refetch()} />}
      </FormDrawer>
    );
  }

  const busy = save.isPending;
  const item = doc.items[index];
  const parentPosition = parents[index] ?? null;
  const problems = itemProblems(doc.items);
  const basic = {
    framework: slug(doc.framework, ID_MAX) ? undefined : `Enter a framework ID of up to ${ID_MAX} characters.`,
    name: doc.name.trim() && doc.name.length <= TITLE_MAX ? undefined : `Enter a name of up to ${TITLE_MAX} characters.`,
  };
  const fields = {
    ...basic,
    edition: slug(doc.edition, FRAMEWORK_EDITION_MAX) && doc.edition !== initial.baseEdition ? undefined : `Enter a new edition of up to ${FRAMEWORK_EDITION_MAX} characters.`,
    sourceNote: doc.sourceNote.trim() && doc.sourceNote.length <= TEXT_MAX ? undefined : `Enter a source note of up to ${TEXT_MAX} characters.`,
    licenceNote: doc.licenceNote.trim() && doc.licenceNote.length <= TEXT_MAX ? undefined : `Enter a licence note of up to ${TEXT_MAX} characters.`,
  };
  function check(field: string, problem?: string) {
    return {
      status: status(checked || blurred.includes(field) ? problem : undefined),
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
      setChecked(true);
      if (invalid >= 0) setIndex(invalid);
      setError("Correct the highlighted fields.");
      requestAnimationFrame(() => form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus());
      return;
    }
    if (publish && !doc.items.some((row) => !row.section)) {
      setError("Add at least one requirement before publishing.");
      return;
    }
    const invalidParent = parents.find((position) => position !== null && problems[position]?.identifier);
    if (invalidParent != null) {
      setChecked(true);
      setIndex(invalidParent);
      setError("Give the parent a unique ID before saving its children.");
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
    <FormDrawer title={initial.baseEdition ? "Publish a new version" : "Custom framework"} size="wide"
      subtitle={initial.baseEdition
        ? `Editing a copy of edition ${initial.baseEdition}. Publishing keeps earlier editions read-only.`
        : "Use your own words. Publishing activates this edition for the workspace."}
      stepKey="edit" formRef={form} onBack={!edited ? () => { setInitial(undefined); setIndex(0); setBlurred([]); setChecked(false); setError(""); } : undefined} onClose={onClose} isDirty={Boolean(edited)} error={error || undefined}
      isSubmitting={busy && Boolean(save.variables?.publish)} isSecondarySubmitting={busy && !save.variables?.publish}
      secondaryActions={<Button variant="secondary" label="Save draft" isDisabled={busy}
        isLoading={busy && !save.variables?.publish} onClick={() => submit(false)} />}
      onSubmit={() => submit(true)} submitLabel="Publish version">
      <TextInput label="Framework name" value={doc.name} isDisabled={busy}
        {...check("name", fields.name)} onChange={(name) => change({ name })} />
      <TextInput label="Framework ID" value={doc.framework} description={slugHelp} isDisabled={busy || source !== "@new"}
        {...check("framework", fields.framework)} onChange={(framework) => change({ framework })} />
      <TextInput label="Edition" value={doc.edition} description={slugHelp} isDisabled={busy}
        {...check("edition", fields.edition)} onChange={(edition) => change({ edition })} />
      <TextArea label="Source note" value={doc.sourceNote} isDisabled={busy}
        {...check("sourceNote", fields.sourceNote)} onChange={(sourceNote) => change({ sourceNote })} />
      <TextArea label="Licence note" value={doc.licenceNote} isDisabled={busy}
        {...check("licenceNote", fields.licenceNote)} onChange={(licenceNote) => change({ licenceNote })} />
      <Actions>
        <Button label="Add section" variant="secondary" isDisabled={busy} onClick={() => add(true)} />
        <Button label="Add requirement" variant="secondary" isDisabled={busy} onClick={() => add(false)} />
      </Actions>
      {item && <>
        <Selector label="Sections and requirements" hasSearch value={String(index)} isDisabled={busy}
          options={doc.items.map((row, i) => ({ value: String(i),
            label: `${row.section ? "Section" : "Requirement"} ${row.identifier || i + 1} · ${row.title || "Untitled"}` }))}
          onChange={(value) => setIndex(Number(value))} />
        <TextInput label={item.section ? "Section ID" : "Requirement ID"} value={item.identifier} isDisabled={busy}
          {...check("id" + index, problems[index]?.identifier)} onChange={(identifier) => update({ identifier })} />
        <TextInput label="Title" value={item.title} isDisabled={busy}
          {...check("title" + index, problems[index]?.title)} onChange={(title) => update({ title })} />
        <TextArea label="Description" description="Describe it in your own words." value={item.description ?? ""}
          {...check("description" + index, problems[index]?.description)} isOptional isDisabled={busy}
          onChange={(description) => update({ description: description || null })} />
        {!item.section && <>
          <Selector label="Section" value={parentPosition === null ? null : String(parentPosition)}
            hasClear isOptional isDisabled={busy}
            options={doc.items.flatMap((row, i) => row.section || i === parentPosition ? [{
              value: String(i), label: [row.identifier, row.title].filter(Boolean).join(" ") || `Section ${i + 1}`,
            }] : [])} onChange={(parent) => {
              setParents(parents.map((position, i) => i === index ? (parent === null ? null : Number(parent)) : position));
              change({});
            }} />
          <MultiSelector label="Mapped controls" value={item.controlIds} hasSearch hasClear isOptional
            options={[...options, ...missing.map((value) => ({ value, label: "Unavailable control" }))]}
            triggerDisplay="labels" isDisabled={busy || !controls.data} onChange={(controlIds) => update({ controlIds })} />
          {controls.isError && <Button label="Retry loading controls" variant="secondary" onClick={() => void controls.refetch()} />}
          {controls.isSuccess && !options.length && <Text>No controls available to map.</Text>}
          {controls.isPending && <Text>Loading controls…</Text>}
        </>}
        {hasChildren && <Text>Removing this item moves its children up one level.</Text>}
        <Button label={item.section ? "Remove section" : "Remove requirement"} variant="secondary" isDisabled={busy}
          onClick={() => {
            setParents(parents.filter((_, i) => i !== index).map((position) => {
              const next = position === index ? parentPosition : position;
              return next !== null && next > index ? next - 1 : next;
            }));
            change({ items: doc.items.filter((_, i) => i !== index) });
            setIndex(Math.max(0, index - 1));
          }} />
      </>}
    </FormDrawer>
  );
}
