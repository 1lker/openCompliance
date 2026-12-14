import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { firstProblem } from "../controls/formProblems";
import { ControlScopeError } from "../controls/transport";
import AudiencePicker from "../policy-acknowledgements/AudiencePicker";
import { useAudienceGroupsPicker } from "../policy-acknowledgements/useAudienceGroupsPicker";
import { useAudiencePeoplePicker } from "../policy-acknowledgements/useAudiencePeoplePicker";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast, useServerError } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  createTraining,
  updateTraining,
  type Training,
  type TrainingDetail,
  type TrainingInput,
  type TrainingMaterialKind,
} from "./transport";

type Field = "title" | "url" | "dueDays" | "audience";

const RENEWAL_OPTIONS = [
  { value: "once", label: "Once" },
  { value: "6", label: "Every 6 months" },
  { value: "12", label: "Every year" },
  { value: "24", label: "Every 2 years" },
];

/** Whether `value` is an http(s) address with a host and no credentials, as the server accepts. */
export function isMaterialUrl(value: string): boolean {
  if (!/^https?:\/\/[^\s/]/i.test(value) || value.length > 2048) return false;
  try {
    const url = new URL(value);
    return (url.protocol === "https:" || url.protocol === "http:") && Boolean(url.hostname)
      && !url.username && !url.password;
  } catch {
    return false;
  }
}

/**
 * DESIGN.md pattern 2 (create and edit form) with pattern 9 (pickers): a training as a link or a video, how long
 * people have to complete it, how often it repeats, and who takes it: everyone, directory groups, or named people.
 */
export default function TrainingDrawer({
  access,
  training,
  onClose,
  onSaved,
  onScopeError,
}: {
  access: WorkspaceAccess;
  /** The training to edit; null starts a new one. */
  training: Training | null;
  onClose: () => void;
  onSaved: (detail: TrainingDetail) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const toast = useActionToast();
  const [title, setTitle] = useState(training?.title ?? "");
  const [description, setDescription] = useState(training?.description ?? "");
  const [materialKind, setMaterialKind] = useState<TrainingMaterialKind>(training?.materialKind ?? "video");
  const [materialUrl, setMaterialUrl] = useState(training?.materialUrl ?? "");
  const [dueDays, setDueDays] = useState(String(training?.dueDays ?? 30));
  const [renewal, setRenewal] = useState(training?.renewalMonths ? String(training.renewalMonths) : training ? "once" : "12");
  const [everyone, setEveryone] = useState(training ? training.audience.everyone : true);
  const [groupIds, setGroupIds] = useState<string[]>(training?.audience.groups.map((group) => group.id) ?? []);
  const [personIds, setPersonIds] = useState<string[]>(training?.audience.people.map((person) => person.id) ?? []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<Partial<Record<Field, string>>>({});
  const serverError = useServerError(error, firstProblem(problems));
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);
  useEffect(() => () => mutation.current?.abort(), []);

  const seedGroups = useMemo(
    () => training?.audience.groups.map((group) => ({ ...group, memberCount: 0 })),
    [training],
  );
  const seedPeople = useMemo(
    () => training?.audience.people.map((person) => ({ ...person, active: true, email: null, memberId: null })),
    [training],
  );
  const refuse = (failure: unknown) => {
    onScopeError(failure);
    onClose();
  };
  const groupsPicker = useAudienceGroupsPicker({ access, enabled: !everyone, seedGroups, onScopeError: refuse });
  const peoplePicker = useAudiencePeoplePicker({ access, enabled: !everyone, activeOnly: true, seedPeople, onScopeError: refuse });

  function submit() {
    if (mutation.current) return;
    const trimmedTitle = title.trim();
    const url = materialUrl.trim();
    const days = /^\d{1,3}$/.test(dueDays.trim()) ? Number(dueDays.trim()) : NaN;
    const next: Partial<Record<Field, string>> = {};
    if (!trimmedTitle || trimmedTitle.length > 160 || trimmedTitle.includes("\n")) next.title = "Name the training in one line.";
    if (!isMaterialUrl(url)) next.url = "Enter an address that starts with https://.";
    if (!(days >= 1 && days <= 365)) next.dueDays = "Enter 1 to 365 days.";
    if (!everyone && groupIds.length === 0 && personIds.length === 0) next.audience = "Choose everyone, a group or a person.";
    setProblems(next);
    if (Object.keys(next).length) return;

    const input: TrainingInput = {
      title: trimmedTitle,
      description: description.trim() || undefined,
      materialKind,
      materialUrl: url,
      dueDays: days,
      renewalMonths: renewal === "once" ? undefined : Number(renewal),
      audience: everyone ? { everyone: true, groupIds: [], personIds: [] } : { everyone: false, groupIds, personIds },
    };
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    serverError.submitted();
    let request: Promise<TrainingDetail>;
    if (training) {
      request = updateTraining(access, training.id, input, withRequestTimeout(controller.signal));
    } else {
      const key = JSON.stringify(input);
      if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
      request = createTraining(access, input, requestKey.current.id, withRequestTimeout(controller.signal));
    }
    void request.then(
      (detail) => {
        if (controller.signal.aborted) return;
        requestKey.current = undefined;
        toast.done(training ? "Training saved." : "Training added.");
        onSaved(detail);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (failure instanceof ControlScopeError
          || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403))) refuse(failure);
        else if (code === "training_title_taken") setProblems({ title: "Another training has this name." });
        else if (code === "training_material_url_invalid") setProblems({ url: "Enter an address that starts with https://." });
        else if (code === "training_audience_empty") setProblems({ audience: "Choose everyone, a group or a person." });
        else if (code === "training_audience_unknown") {
          setProblems({ audience: "A group or person was removed from the directory. Choose again." });
        } else if (code === "request_id_reused") {
          requestKey.current = undefined;
          setError("A training was already added with other details. Check them and save again.");
        } else setError(training ? "Could not save the training. Try again." : "Could not add the training. Try again.");
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  const status = (field: Field) => problems[field] ? { type: "error" as const, message: problems[field] } : undefined;
  const dirty = training
    ? title !== training.title || materialUrl !== training.materialUrl || description !== (training.description ?? "")
      || materialKind !== training.materialKind || dueDays !== String(training.dueDays)
      || everyone !== training.audience.everyone
      || groupIds.join() !== training.audience.groups.map((group) => group.id).join()
      || personIds.join() !== training.audience.people.map((person) => person.id).join()
      || renewal !== (training.renewalMonths ? String(training.renewalMonths) : "once")
    : Boolean(title || materialUrl || description || !everyone || dueDays !== "30" || renewal !== "12");

  return (
    <FormDrawer
      title={training ? "Edit training" : "New training"}
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={submit}
      submitLabel={training ? "Save training" : "Add training"}
      isSubmitting={busy}
      isDirty={dirty}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <TextInput
        label="Title"
        placeholder="For example Security awareness 2027"
        value={title}
        onChange={setTitle}
        status={status("title")}
        isDisabled={busy}
      />
      <RadioList
        label="Material"
        value={materialKind}
        isDisabled={busy}
        onChange={(value) => setMaterialKind(value === "link" ? "link" : "video")}
      >
        <RadioListItem value="video" label="A video" description="On YouTube, Vimeo, your drive or any other page." />
        <RadioListItem value="link" label="A link" description="A course, a document or a quiz on another site." />
      </RadioList>
      <TextInput
        label="Address"
        type="url"
        placeholder="https://"
        value={materialUrl}
        onChange={setMaterialUrl}
        status={status("url")}
        isDisabled={busy}
      />
      <TextArea
        label="Instructions"
        isOptional
        description="Shown to each person beside the material."
        value={description}
        maxLength={2000}
        onChange={setDescription}
        isDisabled={busy}
      />
      <TextInput
        label="Days to complete"
        description="Counted from the day it is assigned to each person."
        inputMode="numeric"
        value={dueDays}
        onChange={setDueDays}
        status={status("dueDays")}
        isDisabled={busy}
      />
      <Selector
        label="Repeats"
        description="A repeating training is due again that long after each completion."
        options={RENEWAL_OPTIONS}
        value={renewal}
        onChange={(value) => setRenewal(value ?? "once")}
        isDisabled={busy}
      />
      <CheckboxInput
        label="Assign to everyone"
        description="Every active person in the directory, including people who join later. Auditors and testers are left out."
        value={everyone}
        onChange={setEveryone}
        isDisabled={busy}
        status={everyone ? status("audience") : undefined}
      />
      {!everyone && (
        <AudiencePicker
          groups={groupsPicker.groups}
          people={peoplePicker.people}
          knownGroupsById={groupsPicker.knownById}
          knownPeopleById={peoplePicker.knownById}
          selectedGroupIds={groupIds}
          selectedPersonIds={personIds}
          onGroupsChange={setGroupIds}
          onPeopleChange={setPersonIds}
          groupsHasMore={groupsPicker.hasMore}
          groupsLoadingMore={groupsPicker.loadingMore}
          onLoadMoreGroups={groupsPicker.loadMore}
          groupsError={problems.audience ?? (groupsPicker.error || undefined)}
          onRetryGroups={groupsPicker.retry}
          peopleHasMore={peoplePicker.hasMore}
          peopleHasMultiplePages={peoplePicker.hasMultiplePages}
          peopleLoading={peoplePicker.loading}
          peopleLoadingMore={peoplePicker.loadingMore}
          onLoadMorePeople={peoplePicker.loadMore}
          peopleSearchQuery={peoplePicker.searchQuery}
          onPeopleSearchChange={peoplePicker.setSearchQuery}
          peopleError={peoplePicker.error || undefined}
          onRetryPeople={peoplePicker.retry}
          groupsDescription="Everyone in the group, now and later."
          isLoading={!groupsPicker.hasLoaded && groupsPicker.loading}
          isDisabled={busy}
        />
      )}
    </FormDrawer>
  );
}
