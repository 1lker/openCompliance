import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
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
import { todayUtcDate } from "../shared/utcDate";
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
  { value: "active", get label() { return OBJECTIVE_STATUS_LABELS.active; } },
  { value: "met", get label() { return OBJECTIVE_STATUS_LABELS.met; } },
  { value: "retired", get label() { return OBJECTIVE_STATUS_LABELS.retired; } },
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
  const { t } = useTranslation("incidents-actions-registers");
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
    initialRef.current.linkedControlIds.map((id) => ({ id, title: t("controlById", { id }) })),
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
    if (!trimmedTitle) return t("enterAnObjectiveTitle");
    if (titleTooLong) return t("keepTheTitleWithinCharacters", { limit: formatCount(TITLE_MAX) });
    if (!trimmedDescription) return t("describeWhatTheObjectiveAchieves");
    if (descriptionTooLong) return t("keepTheDescriptionWithinCharacters", { limit: formatCount(TEXT_MAX) });
    if (!trimmedMeasurementMethod) return t("explainHowTheObjectiveIsMeasured");
    if (measurementTooLong) return t("keepTheMeasurementMethodWithinCharacters", { limit: formatCount(TEXT_MAX) });
    if (!isControlDate(targetOn)) return t("chooseAValidTargetDate");
    if (!ownerMemberId) return t("chooseAnOwnerForThisObjective");
    if (linkedControlIds.length > LINKED_ITEMS_MAX) return t("linkAtMostControls", { limit: formatCount(LINKED_ITEMS_MAX) });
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
      onSaved(response.objective, existing ? t("ismsObjectiveUpdated") : t("ismsObjectiveRecorded"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "revision_changed") {
        setRevisionConflict(true);
        setError(t("thisISMSObjectiveChangedSinceYouOpened"));
        return;
      }
      if (code === "request_id_reused") {
        requestIdRef.current = createRequestId("isms-obj");
      }
      setError(t("couldNotSaveTheISMSObjectiveTry"));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={existing ? t("editISMSObjective") : t("addISMSObjective")}
      subtitle={existing ? t("nextRevision", { value: formatCount(existing.revision + 1) }) : undefined}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={existing ? t("saveObjective") : t("addObjective")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={revisionConflict ? undefined : error || undefined}
    >
      {revisionConflict && (
        <Notice
          status="error"
          title={t("objectiveChangedSinceYouOpenedIt")}
          description={error}
          action={(
            <Button
              label={t("reloadObjectives")}
              variant="secondary"
              onClick={() => {
                onReload();
                onClose();
              }}
            />
          )}
        />
      )}

      <FormSection title={t("basics")}>
        <TextInput
          label={t("objectiveTitle")}
          value={title}
          onChange={(value) => { setTitle(value); resetCreateRequestId(); setError(""); }}
          isDisabled={busy}
          status={
            submitted && !trimmedTitle
              ? { type: "error", message: t("enterAnObjectiveTitle") }
              : titleTooLong
                ? { type: "error", message: t("keepWithinCharacters", { limit: formatCount(TITLE_MAX) }) }
                : undefined
          }
        />

        <TextArea
          label={t("description")}
          value={description}
          onChange={(value) => { setDescription(value); resetCreateRequestId(); setError(""); }}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={
            submitted && !trimmedDescription
              ? { type: "error", message: t("describeTheObjective") }
              : descriptionTooLong
                ? { type: "error", message: t("keepWithinCharacters", { limit: formatCount(TEXT_MAX) }) }
                : undefined
          }
        />

        <TextArea
          label={t("measurementMethod")}
          value={measurementMethod}
          onChange={(value) => { setMeasurementMethod(value); resetCreateRequestId(); setError(""); }}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={
            submitted && !trimmedMeasurementMethod
              ? { type: "error", message: t("specifyHowThisObjectiveIsMeasured") }
              : measurementTooLong
                ? { type: "error", message: t("keepWithinCharacters", { limit: formatCount(TEXT_MAX) }) }
                : undefined
          }
        />
      </FormSection>

      <FormSection title={t("ownershipAndTarget")}>
        <PersonPicker
          access={access}
          role="operator"
          label={t("owner")}
          value={ownerMemberId}
          onChange={(memberId) => { setOwnerMemberId(memberId); resetCreateRequestId(); setError(""); }}
          knownPeople={knownPeople}
          onAuthFailure={onAccessChange}
          isRequired
          isDisabled={busy}
          status={submitted && !ownerMemberId ? { type: "error", message: t("chooseAnOwner") } : undefined}
        />
        <FieldPair>
          <DateField
            label={t("targetDate")} utcSuffix={false}
            value={toDateValue(targetOn)}
            onChange={(value) => { setTargetOn(value ?? ""); resetCreateRequestId(); setError(""); }}
            isDisabled={busy}
            status={
              submitted && !isControlDate(targetOn)
                ? { type: "error", message: t("chooseATargetDate") }
                : status === "active" && isControlDate(targetOn) && targetOn < todayUtcDate()
                  ? { type: "warning", message: t("targetDateHasPassed") }
                  : undefined
            }
          />

          <Selector
            label={t("status")}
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
          label={t("linkedWorkspaceControls")}
          isMultiple
          isOptional
          value={selectedControls}
          onChange={(next) => { setSelectedControls(next); resetCreateRequestId(); setError(""); }}
          isDisabled={busy}
          status={linkedControlIds.length > LINKED_ITEMS_MAX
            ? { type: "error", message: t("linkAtMostControls", { limit: formatCount(LINKED_ITEMS_MAX) }) } : undefined}
          onAccessError={(failure) => {
            if (isAuthError(failure)) onAccessChange(failure);
          }}
        />
      </FormSection>
    </FormDrawer>
  );
}
