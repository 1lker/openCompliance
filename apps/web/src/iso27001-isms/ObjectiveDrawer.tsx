import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { DateField, toDateValue } from "../ui/DateField";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker, type NamedControl } from "../ui/pickers/ControlPicker";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { OBJECTIVE_STATUS_LABELS, sameIdSet } from "./labels";
import { workspaceControlsCatalogQuery } from "./queries";
import {
  createIsmsObjective,
  updateIsmsObjective,
  type IsmsObjective,
  type IsmsObjectiveStatus,
} from "./transport";
import { Notice } from "../ui/states";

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
    targetOn: existing?.targetOn ?? "",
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
  const [selectedControls, setSelectedControls] = useState<NamedControl[]>(() =>
    initialRef.current.linkedControlIds.map((id) => ({ id, title: `Control ${id}` })),
  );
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [revisionConflict, setRevisionConflict] = useState(false);
  const requestIdRef = useRef(createRequestId("isms-obj"));
  const controllerRef = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    setBusy(false);
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, [scopeKey]);

  const controlsQuery = useQuery(workspaceControlsCatalogQuery(access, initialRef.current.linkedControlIds.length > 0));

  useEffect(() => {
    if (!controlsQuery.data || controlsQuery.data.length === 0) return;
    const titles = new Map(controlsQuery.data.map((control) => [control.id, control.title]));
    setSelectedControls((current) => {
      let changed = false;
      const next = current.map((item) => {
        const resolved = titles.get(item.id);
        if (resolved && resolved !== item.title) {
          changed = true;
          return { id: item.id, title: resolved };
        }
        return item;
      });
      return changed ? next : current;
    });
  }, [controlsQuery.data]);

  const linkedControlIds = useMemo(() => selectedControls.map((control) => control.id), [selectedControls]);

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

  const trimmedTitle = trimProgramText(title);
  const trimmedDescription = trimProgramText(description);
  const trimmedMeasurementMethod = trimProgramText(measurementMethod);
  const titleTooLong = codePointLength(trimmedTitle) > TITLE_MAX;
  const descriptionTooLong = codePointLength(trimmedDescription) > TEXT_MAX;
  const measurementTooLong = codePointLength(trimmedMeasurementMethod) > TEXT_MAX;

  const missingReason = (() => {
    if (!trimmedTitle) return "Enter an objective title.";
    if (titleTooLong) return `Keep the title within ${TITLE_MAX} characters.`;
    if (!trimmedDescription) return "Describe what the objective achieves.";
    if (descriptionTooLong) return `Keep the description within ${TEXT_MAX} characters.`;
    if (!trimmedMeasurementMethod) return "Explain how the objective is measured.";
    if (measurementTooLong) return `Keep the measurement method within ${TEXT_MAX} characters.`;
    if (!isControlDate(targetOn)) return "Choose a valid target date.";
    if (!ownerMemberId) return "Choose an owner for this objective.";
    if (linkedControlIds.length > LINKED_ITEMS_MAX) return `Link at most ${LINKED_ITEMS_MAX} controls.`;
    return null;
  })();

  function resetCreateRequestId() {
    if (!existing) requestIdRef.current = createRequestId("isms-obj");
  }

  async function handleSubmit() {
    setSubmitted(true);
    if (missingReason || busy) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    setRevisionConflict(false);
    try {
      const response = existing
        ? await updateIsmsObjective(
            access,
            existing.id,
            {
              expectedRevision: existing.revision,
              title: trimmedTitle,
              description: trimmedDescription,
              measurementMethod: trimmedMeasurementMethod,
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
              title: trimmedTitle,
              description: trimmedDescription,
              measurementMethod: trimmedMeasurementMethod,
              targetOn,
              ownerMemberId,
              status,
              linkedControlIds,
            },
            requestIdRef.current,
            controller.signal,
          );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("isms-obj");
      onSaved(response.objective, existing ? "ISMS objective updated." : "ISMS objective recorded.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "revision_changed") {
        setRevisionConflict(true);
        setError("This ISMS objective changed since you opened it. Reload before saving again.");
        return;
      }
      if (code === "request_id_reused") {
        requestIdRef.current = createRequestId("isms-obj");
      }
      setError("Could not save the ISMS objective. Try again.");
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  return (
    <FormDrawer
      title={existing ? "Edit ISMS objective" : "Add ISMS objective"}
      subtitle={existing ? `Revision ${existing.revision + 1}` : undefined}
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
        <Notice
          status="error"
          title="Objective changed since you opened it"
          description={error}
          action={(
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

      <FormSection title="Basics">
        <TextInput
          label="Objective title"
          value={title}
          onChange={(value) => { setTitle(value); resetCreateRequestId(); setError(""); }}
          isDisabled={busy}
          status={
            submitted && !trimmedTitle
              ? { type: "error", message: "Enter an objective title." }
              : titleTooLong
                ? { type: "error", message: `Keep within ${TITLE_MAX} characters.` }
                : undefined
          }
        />

        <TextArea
          label="Description"
          value={description}
          onChange={(value) => { setDescription(value); resetCreateRequestId(); setError(""); }}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={
            submitted && !trimmedDescription
              ? { type: "error", message: "Describe the objective." }
              : descriptionTooLong
                ? { type: "error", message: `Keep within ${TEXT_MAX} characters.` }
                : undefined
          }
        />

        <TextArea
          label="Measurement method"
          value={measurementMethod}
          onChange={(value) => { setMeasurementMethod(value); resetCreateRequestId(); setError(""); }}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={
            submitted && !trimmedMeasurementMethod
              ? { type: "error", message: "Specify how this objective is measured." }
              : measurementTooLong
                ? { type: "error", message: `Keep within ${TEXT_MAX} characters.` }
                : undefined
          }
        />
      </FormSection>

      <FormSection title="Ownership and target">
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
        <FieldPair>
          <DateField
            label="Target date" utcSuffix={false}
            value={toDateValue(targetOn)}
            onChange={(value) => { setTargetOn(value ?? ""); resetCreateRequestId(); setError(""); }}
            isDisabled={busy}
            status={submitted && !isControlDate(targetOn) ? { type: "error", message: "Choose a target date." } : undefined}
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
        </FieldPair>

        <ControlPicker
          access={access}
          label="Linked workspace controls"
          isMultiple
          isOptional
          value={selectedControls}
          onChange={(next) => { setSelectedControls(next); resetCreateRequestId(); setError(""); }}
          isDisabled={busy}
          onAccessError={(failure) => {
            if (isAuthError(failure)) onAccessChange(failure);
          }}
        />
      </FormSection>
    </FormDrawer>
  );
}
