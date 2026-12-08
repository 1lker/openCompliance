import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { DateField } from "../ui/DateField";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  isIsoDateString,
  MAX_LINKED_CONTROLS,
  OBJECTIVE_STATUS_LABELS,
  sameIdSet,
  TEXT_MAX,
  TITLE_MAX,
  toDateValue,
  todayUtcDate,
} from "./labels";
import { workspaceControlsCatalogQuery } from "./queries";
import {
  createIsmsObjective,
  Iso27001ApiError,
  updateIsmsObjective,
  type IsmsObjective,
  type IsmsObjectiveStatus,
} from "./transport";

const STATUS_OPTIONS: { value: IsmsObjectiveStatus; label: string }[] = [
  { value: "active", label: OBJECTIVE_STATUS_LABELS.active },
  { value: "met", label: OBJECTIVE_STATUS_LABELS.met },
  { value: "retired", label: OBJECTIVE_STATUS_LABELS.retired },
];

export default function ObjectiveDrawer({
  access,
  existing,
  onSaved,
  onReload,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  existing: IsmsObjective | null;
  onSaved: (objective: IsmsObjective, message: string) => void;
  onReload: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const initialRef = useRef({
    title: existing?.title ?? "",
    description: existing?.description ?? "",
    measurementMethod: existing?.measurementMethod ?? "",
    targetOn: existing?.targetOn ?? todayUtcDate(),
    ownerMemberId: existing?.ownerMemberId ?? access.memberId,
    status: (existing?.status ?? "active") as IsmsObjectiveStatus,
    linkedControlIds: existing?.linkedControlIds ?? [],
  });

  const [title, setTitle] = useState(initialRef.current.title);
  const [description, setDescription] = useState(initialRef.current.description);
  const [measurementMethod, setMeasurementMethod] = useState(initialRef.current.measurementMethod);
  const [targetOn, setTargetOn] = useState(initialRef.current.targetOn);
  const [ownerMemberId, setOwnerMemberId] = useState(initialRef.current.ownerMemberId);
  const [status, setStatus] = useState<IsmsObjectiveStatus>(initialRef.current.status);
  const [linkedControlIds, setLinkedControlIds] = useState<string[]>(initialRef.current.linkedControlIds);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [revisionConflict, setRevisionConflict] = useState(false);
  const requestIdRef = useRef(createRequestId("isms-obj"));

  const controlsQuery = useQuery(workspaceControlsCatalogQuery(access, true));

  const controlOptions = useMemo(() => {
    const byId = new Map<string, string>();
    for (const cid of initialRef.current.linkedControlIds) {
      byId.set(cid, `Control #${cid}`);
    }
    for (const control of controlsQuery.data ?? []) {
      byId.set(control.id, control.title);
    }
    return [...byId.entries()].map(([value, label]) => ({ value, label }));
  }, [controlsQuery.data]);

  const knownPeople = useMemo(
    () => (existing?.owner ? [existing.owner] : []),
    [existing?.owner],
  );

  const isDirty = title !== initialRef.current.title
    || description !== initialRef.current.description
    || measurementMethod !== initialRef.current.measurementMethod
    || targetOn !== initialRef.current.targetOn
    || ownerMemberId !== initialRef.current.ownerMemberId
    || status !== initialRef.current.status
    || !sameIdSet(linkedControlIds, initialRef.current.linkedControlIds);

  const missingReason = (() => {
    if (!title.trim()) return "Enter an objective title.";
    if (title.trim().length > TITLE_MAX) return `Keep the title within ${TITLE_MAX} characters.`;
    if (!description.trim()) return "Describe what the objective achieves.";
    if (description.trim().length > TEXT_MAX) return `Keep the description within ${TEXT_MAX} characters.`;
    if (!measurementMethod.trim()) return "Explain how the objective is measured.";
    if (measurementMethod.trim().length > TEXT_MAX) return `Keep the measurement method within ${TEXT_MAX} characters.`;
    if (!isIsoDateString(targetOn)) return "Choose a valid target date (UTC).";
    if (!ownerMemberId) return "Choose an owner for this objective.";
    if (linkedControlIds.length > MAX_LINKED_CONTROLS) return `Link at most ${MAX_LINKED_CONTROLS} controls.`;
    return null;
  })();

  function resetCreateRequestId() {
    if (!existing) requestIdRef.current = createRequestId("isms-obj");
  }

  async function handleSubmit() {
    setSubmitted(true);
    if (missingReason || busy) return;
    setBusy(true);
    setError("");
    setRevisionConflict(false);
    const controller = new AbortController();
    try {
      const response = existing
        ? await updateIsmsObjective(
            access,
            existing.id,
            {
              expectedRevision: existing.revision,
              title: title.trim(),
              description: description.trim(),
              measurementMethod: measurementMethod.trim(),
              targetOn,
              ownerMemberId,
              status,
              linkedControlIds,
            },
            controller.signal,
          )
        : await createIsmsObjective(
            access,
            {
              title: title.trim(),
              description: description.trim(),
              measurementMethod: measurementMethod.trim(),
              targetOn,
              ownerMemberId,
              status,
              linkedControlIds,
            },
            requestIdRef.current,
            controller.signal,
          );
      requestIdRef.current = createRequestId("isms-obj");
      onSaved(response.objective, existing ? "ISMS objective updated." : "ISMS objective recorded.");
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof Iso27001ApiError && failure.code === "revision_changed") {
        setRevisionConflict(true);
        setError("This ISMS objective changed since you opened it. Reload before saving again.");
        return;
      }
      if (failure instanceof Iso27001ApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId("isms-obj");
      }
      setError("Could not save the ISMS objective. Try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={existing ? "Edit ISMS objective" : "Add ISMS objective"}
      subtitle={existing
        ? `Clause 6.2 · Saves revision ${existing.revision + 1}`
        : "Record a measurable Clause 6.2 information security objective."}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={existing ? "Save objective" : "Add objective"}
      isSubmitting={busy}
      isDirty={isDirty}
      error={revisionConflict ? undefined : error || undefined}
      disabledReason={submitted && missingReason ? missingReason : undefined}
    >
      {revisionConflict && (
        <Banner
          status="error"
          role="alert"
          title="Objective changed since you opened it"
          description={error}
          endContent={(
            <Button
              label="Reload objectives"
              variant="secondary"
              onClick={() => {
                onReload();
                onClose();
              }}
            />
          )}
        />
      )}

      <TextInput
        label="Objective title"
        value={title}
        onChange={(value) => { setTitle(value); resetCreateRequestId(); setError(""); }}
        isDisabled={busy}
        status={
          submitted && !title.trim()
            ? { type: "error", message: "Enter an objective title." }
            : title.trim().length > TITLE_MAX
              ? { type: "error", message: `Keep within ${TITLE_MAX} characters.` }
              : undefined
        }
      />

      <TextArea
        label="Description"
        description="What the information security objective seeks to achieve and how it aligns with security policy."
        value={description}
        onChange={(value) => { setDescription(value); resetCreateRequestId(); setError(""); }}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        status={
          submitted && !description.trim()
            ? { type: "error", message: "Describe the objective." }
            : description.trim().length > TEXT_MAX
              ? { type: "error", message: `Keep within ${TEXT_MAX} characters.` }
              : undefined
        }
      />

      <TextArea
        label="Measurement method"
        description="How progress and attainment will be monitored and measured."
        value={measurementMethod}
        onChange={(value) => { setMeasurementMethod(value); resetCreateRequestId(); setError(""); }}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        status={
          submitted && !measurementMethod.trim()
            ? { type: "error", message: "Specify how this objective is measured." }
            : measurementMethod.trim().length > TEXT_MAX
              ? { type: "error", message: `Keep within ${TEXT_MAX} characters.` }
              : undefined
        }
      />

      <DateField
        label="Target date (UTC)"
        value={toDateValue(targetOn)}
        onChange={(value) => { setTargetOn(value ?? ""); resetCreateRequestId(); setError(""); }}
        isDisabled={busy}
        status={submitted && !isIsoDateString(targetOn) ? { type: "error", message: "Choose a target date." } : undefined}
      />

      <PersonPicker
        access={access}
        role="operator"
        label="Owner"
        value={ownerMemberId}
        onChange={(memberId) => { setOwnerMemberId(memberId); resetCreateRequestId(); setError(""); }}
        knownPeople={knownPeople}
        onAuthFailure={onAccessChange}
        isRequired
        isDisabled={busy}
        status={submitted && !ownerMemberId ? { type: "error", message: "Choose an owner." } : undefined}
      />

      <Selector
        label="Status"
        options={STATUS_OPTIONS}
        value={status}
        onChange={(value) => {
          if (value === "active" || value === "met" || value === "retired") setStatus(value);
          resetCreateRequestId();
          setError("");
        }}
        isDisabled={busy}
      />

      <MultiSelector
        label="Linked workspace controls"
        placeholder={controlsQuery.isLoading ? "Loading controls" : "Choose controls"}
        options={controlOptions}
        value={linkedControlIds}
        onChange={(next) => { setLinkedControlIds(next); resetCreateRequestId(); setError(""); }}
        isOptional
        isLoading={controlsQuery.isLoading}
        isDisabled={busy}
        status={linkedControlIds.length > MAX_LINKED_CONTROLS
          ? { type: "error", message: `Link at most ${MAX_LINKED_CONTROLS} controls.` }
          : undefined}
      />
    </FormDrawer>
  );
}
