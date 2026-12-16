import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../../api";
import { dayBefore } from "../../audit-engagements/helpers";
import { listAuditEngagements } from "../../audit-engagements/transport";
import type { AuditEngagement } from "../../audit-engagements/types";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { formatDate } from "../../ui/format";
import { PageFailure } from "../../ui/layout";
import { Pager } from "../../ui/states";
import { AUDIT_ENGAGEMENT_PAGE_SIZE } from "../../shared/limits";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { PersonPicker } from "../../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { CSF_FUNCTION_LABELS, INCIDENT_STATE_LABELS } from "../display";
import { useIncidentCacheSync } from "../queries";
import {
  changeIncidentOwner,
  changeIncidentSeverity,
  changeIncidentState,
  pinIncidentToEngagement,
} from "../transport";
import {
  CSF_FUNCTIONS,
  INCIDENT_SEVERITIES,
  isBreachKind,
  type CsfFunction,
  type IncidentDetail,
  type IncidentSettings,
  type IncidentSeverity,
  type IncidentState,
  type IncidentSummary,
} from "../types";
import {
  defaultCsfFunctionForState,
  focusFirstInvalid,
  isValidOptionalText,
  isValidIncidentText,
  MAX_TEXT_CHARS,
  RESPONSE_PHASE_HELPER,
  severityOptions,
  trimText,
  useIncidentWrite,
} from "./formHelpers";

export type SingleFactAction = "owner" | "severity" | "state" | "engagement";

export interface SingleFactDialogsProps {
  access: WorkspaceAccess;
  action: SingleFactAction | null;
  nextState?: Exclude<IncidentState, "closed">;
  incident: IncidentSummary | IncidentDetail | null;
  settings?: IncidentSettings;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

const NON_CLOSED_STATES: readonly Exclude<IncidentState, "closed">[] = [
  "open",
  "investigating",
  "contained",
  "resolved",
];

const REOPEN_STATES: readonly Exclude<IncidentState, "closed">[] = [
  "open",
  "investigating",
];

export const stateOptions = NON_CLOSED_STATES.map((value) => ({
  value,
  label: INCIDENT_STATE_LABELS[value],
}));

export const reopenStateOptions = REOPEN_STATES.map((value) => ({
  value,
  label: INCIDENT_STATE_LABELS[value],
}));

const csfOptions = CSF_FUNCTIONS.map((value) => ({
  value,
  label: CSF_FUNCTION_LABELS[value],
}));

function isNonClosedState(value: string | null | undefined): value is Exclude<IncidentState, "closed"> {
  return typeof value === "string" && (NON_CLOSED_STATES as readonly string[]).includes(value);
}

function isSeverity(value: string | null | undefined): value is IncidentSeverity {
  return typeof value === "string" && (INCIDENT_SEVERITIES as readonly string[]).includes(value);
}

function isCsfFunction(value: string | null | undefined): value is CsfFunction {
  return typeof value === "string" && (CSF_FUNCTIONS as readonly string[]).includes(value);
}

function ChangeOwnerDialog({
  access,
  incident,
  onClose,
  onSaved,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  incident: IncidentSummary | IncidentDetail;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [ownerMemberId, setOwnerMemberId] = useState(incident.ownerActive ? incident.ownerMemberId : "");
  const [problem, setProblem] = useState<FieldProblem<"owner"> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  function submit() {
    if (write.busy) return;
    if (!ownerMemberId.trim()) {
      setProblem({ field: "owner", message: "Choose an active operator as the owner." });
      setFocusCount((count) => count + 1);
      return;
    }
    setProblem(null);
    void write.run(
      (requestId, signal) => changeIncidentOwner(access, incident.id, requestId, ownerMemberId, signal),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(response.incident, "Owner updated.");
      },
    );
  }

  return (
    <FormDialog
      title="Change owner"
      subtitle={`${incident.reference} · ${incident.title}`}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Save owner"
      isSubmitting={write.busy}
      error={write.error || undefined}
      formRef={formRef}
    >
      <PersonPicker
        access={access}
        role="operator"
        label="Owner"
        value={ownerMemberId}
        onChange={(value) => { setOwnerMemberId(value); setProblem(null); write.clearError(); }}
        onAuthFailure={onAccessChange}
        knownPeople={[incident.owner]}
        isRequired
        isDisabled={write.busy}
        status={fieldStatus(problem, "owner")}
      />
    </FormDialog>
  );
}

function ChangeSeverityDialog({
  access,
  incident,
  settings,
  onClose,
  onSaved,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  incident: IncidentSummary | IncidentDetail;
  settings?: IncidentSettings;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [severity, setSeverity] = useState<IncidentSeverity>(incident.severity);
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<FieldProblem<"reason"> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);
  const options = useMemo(() => severityOptions(settings), [settings]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  function submit() {
    if (write.busy) return;
    if (!isValidOptionalText(reason, MAX_TEXT_CHARS)) {
      setProblem({ field: "reason", message: `Use up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.` });
      setFocusCount((count) => count + 1);
      return;
    }
    setProblem(null);
    void write.run(
      (requestId, signal) => changeIncidentSeverity(
        access,
        incident.id,
        requestId,
        { severity, reason: trimText(reason) || null },
        signal,
      ),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(response.incident, "Severity updated.");
      },
    );
  }

  return (
    <FormDialog
      title="Change severity"
      subtitle={`${incident.reference} · ${incident.title}`}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Save severity"
      isSubmitting={write.busy}
      error={write.error || undefined}
      formRef={formRef}
    >
      <Selector
        label="Severity"
        options={options}
        value={severity}
        onChange={(value) => { if (isSeverity(value)) setSeverity(value); write.clearError(); }}
        isDisabled={write.busy}
      />
      <TextArea
        label="Reason"
        description="Recorded in the timeline."
        value={reason}
        onChange={(value) => { setReason(value); setProblem(null); write.clearError(); }}
        rows={2}
        maxLength={MAX_TEXT_CHARS}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problem, "reason")}
      />
    </FormDialog>
  );
}

function ChangeStateDialog({
  nextState,
  access,
  incident,
  onClose,
  onSaved,
  onAccessChange,
}: {
  nextState?: Exclude<IncidentState, "closed">;
  access: WorkspaceAccess;
  incident: IncidentSummary | IncidentDetail;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const reopening = incident.state === "closed";
  const initialPhaseMatchesState =
    incident.state !== "closed"
    && incident.csfFunction === defaultCsfFunctionForState(incident.state);
  const [state, setState] = useState<Exclude<IncidentState, "closed">>(
    nextState ?? (incident.state === "closed" ? "investigating" : incident.state),
  );
  const [csfFunction, setCsfFunction] = useState<CsfFunction | null>(
    nextState && initialPhaseMatchesState ? defaultCsfFunctionForState(nextState) : incident.csfFunction,
  );
  const [phaseManuallyChosen, setPhaseManuallyChosen] = useState(!initialPhaseMatchesState);
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<FieldProblem<"reason"> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  function validateReason(): FieldProblem<"reason"> | null {
    if (reopening) {
      return isValidIncidentText(reason, MAX_TEXT_CHARS)
        ? null
        : { field: "reason", message: "Enter a reason to reopen this closed incident." };
    }
    return isValidOptionalText(reason, MAX_TEXT_CHARS)
      ? null
      : { field: "reason", message: `Use up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.` };
  }

  function submit() {
    if (write.busy) return;
    const next = validateReason();
    setProblem(next);
    if (next) {
      setFocusCount((count) => count + 1);
      return;
    }
    void write.run(
      (requestId, signal) => changeIncidentState(
        access,
        incident.id,
        requestId,
        { state, csfFunction, reason: trimText(reason) || null },
        signal,
      ),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(response.incident, reopening ? `${response.incident.reference} reopened.` : "Status updated.");
      },
    );
  }

  return (
    <FormDialog
      title={reopening ? "Reopen incident" : "Change status"}
      subtitle={`${incident.reference} · ${incident.title}`}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={reopening ? "Reopen incident" : "Save status"}
      isSubmitting={write.busy}
      error={write.error || undefined}
      formRef={formRef}
    >
      <Selector
        label="Status"
        description={
          reopening
            ? "Reopening returns a closed incident to Open or Investigating."
            : "Use Close incident to record root cause and corrective actions."
        }
        options={reopening ? reopenStateOptions : stateOptions}
        value={state}
        onChange={(value) => {
          if (isNonClosedState(value)) {
            setState(value);
            if (!phaseManuallyChosen) setCsfFunction(defaultCsfFunctionForState(value));
          }
          write.clearError();
        }}
        isDisabled={write.busy}
      />
      <Selector
        label="Response phase"
        description={RESPONSE_PHASE_HELPER}
        options={csfOptions}
        value={csfFunction}
        onChange={(value) => {
          setPhaseManuallyChosen(true);
          setCsfFunction(isCsfFunction(value) ? value : null);
          write.clearError();
        }}
        hasClear
        isOptional
        isDisabled={write.busy}
      />
      <TextArea
        label="Reason"
        description={
          reopening
            ? "Required when reopening a closed incident; recorded in the timeline."
            : "Recorded in the timeline."
        }
        value={reason}
        onChange={(value) => { setReason(value); setProblem(null); write.clearError(); }}
        onBlur={() => { if (reopening || reason.trim()) setProblem(validateReason()); }}
        rows={2}
        maxLength={MAX_TEXT_CHARS}
        isOptional={!reopening}
        isDisabled={write.busy}
        status={fieldStatus(problem, "reason")}
      />
    </FormDialog>
  );
}

function PinEngagementDialog({
  access,
  incident,
  onClose,
  onSaved,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  incident: IncidentSummary | IncidentDetail;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [engagements, setEngagements] = useState<AuditEngagement[]>([]);
  const [cursors, setCursors] = useState<string[]>([]);
  const [nextAfter, setNextAfter] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [engagementId, setEngagementId] = useState("");
  const [selectedEngagement, setSelectedEngagement] = useState<AuditEngagement | null>(null);
  const [redactRestrictedFields, setRedactRestrictedFields] = useState(true);
  const [problem, setProblem] = useState<FieldProblem<"engagement"> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const loadControllerRef = useRef<AbortController | null>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  const pinnedIds = useMemo(() => {
    if ("engagements" in incident && Array.isArray(incident.engagements)) {
      return new Set(incident.engagements.map((pin) => pin.engagementId));
    }
    return new Set<string>();
  }, [incident]);

  const loadPage = useCallback(async (after?: string) => {
    loadControllerRef.current?.abort();
    const controller = new AbortController();
    loadControllerRef.current = controller;
    setLoading(true);
    setLoadError("");
    try {
      const page = await listAuditEngagements(after, controller.signal);
      if (controller.signal.aborted) return;
      setEngagements(page.engagements);
      setNextAfter(page.nextAfter ?? null);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessChange(failure);
        return;
      }
      setLoadError("Could not load audit engagements.");
    } finally {
      if (!controller.signal.aborted) {
        setLoading(false);
      }
    }
  }, [onAccessChange]);

  useEffect(() => {
    void loadPage();
    return () => loadControllerRef.current?.abort();
  }, [loadPage]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const pageNumber = cursors.length + 1;
  const activeCursor = cursors.at(-1);

  function goToPage(targetPage: number) {
    if (targetPage > pageNumber && nextAfter) {
      const nextCursors = [...cursors, nextAfter];
      setCursors(nextCursors);
      void loadPage(nextAfter);
    } else if (targetPage < pageNumber) {
      const nextCursors = cursors.slice(0, Math.max(targetPage - 1, 0));
      setCursors(nextCursors);
      void loadPage(nextCursors.at(-1));
    }
  }

  const availableEngagements = useMemo(() => {
    const byId = new Map<string, AuditEngagement>();
    if (selectedEngagement && !pinnedIds.has(selectedEngagement.id) && !selectedEngagement.revokedAt) {
      byId.set(selectedEngagement.id, selectedEngagement);
    }
    for (const engagement of engagements) {
      if (!pinnedIds.has(engagement.id) && !engagement.revokedAt) {
        byId.set(engagement.id, engagement);
      }
    }
    return [...byId.values()];
  }, [engagements, pinnedIds, selectedEngagement]);

  const availableOptions = useMemo(
    () => availableEngagements.map((engagement) => ({
      value: engagement.id,
      label: engagement.title,
      description: engagement.asOfOn
        ? `As of ${formatDate(engagement.asOfOn)}`
        : `${formatDate(engagement.periodFrom)} – ${formatDate(dayBefore(engagement.periodUntil))}`,
    })),
    [availableEngagements],
  );

  function submit() {
    if (write.busy) return;
    if (!engagementId) {
      setProblem({ field: "engagement", message: "Choose an audit engagement." });
      setFocusCount((count) => count + 1);
      return;
    }
    setProblem(null);
    void write.run(
      (requestId, signal) => pinIncidentToEngagement(
        access,
        incident.id,
        requestId,
        { engagementId, redactRestrictedFields },
        signal,
      ),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(response.incident, "Incident pinned to audit engagement.");
      },
    );
  }

  return (
    <FormDialog
      title="Pin to audit engagement"
      subtitle={`${incident.reference} · ${incident.title}`}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Pin to engagement"
      isSubmitting={write.busy}
      isSubmitDisabled={loading || availableOptions.length === 0}
      error={write.error || undefined}
      formRef={formRef}
    >
      {loadError && (
        <PageFailure
          kind="load"
          title={loadError}
          action={(
            <Button
              type="button"
              label="Retry"
              variant="secondary"
              isDisabled={write.busy}
              onClick={() => void loadPage(activeCursor)}
            />
          )}
        />
      )}
      {loading ? (
        <RegionSkeleton label="Loading audit engagements" rows={1} />
      ) : availableOptions.length === 0 ? (
        !loadError && (
          <Text color="secondary">
            {pageNumber > 1
              ? "No unpinned audit engagements on this page."
              : "No unpinned audit engagements are available in this workspace."}
          </Text>
        )
      ) : (
        <Selector
          label="Audit engagement"
          placeholder="Choose an engagement"
          options={availableOptions}
          value={engagementId || undefined}
          onChange={(value) => {
            const nextId = value ?? "";
            setEngagementId(nextId);
            setSelectedEngagement(availableEngagements.find((item) => item.id === nextId) ?? null);
            setProblem(null);
            write.clearError();
          }}
          isDisabled={write.busy}
          status={fieldStatus(problem, "engagement")}
        />
      )}
      {(pageNumber > 1 || nextAfter !== null) && (
        <Pager
          label="Audit engagement pages"
          page={pageNumber}
          pageSize={AUDIT_ENGAGEMENT_PAGE_SIZE}
          itemCount={engagements.length}
          hasMore={nextAfter !== null}
          isDisabled={write.busy || loading}
          onChange={goToPage}
        />
      )}
      <CheckboxInput
        label={isBreachKind(incident.kind)
          ? "Redact restricted breach fields for reviewers"
          : "Redact internal notes for reviewers"}
        description={isBreachKind(incident.kind)
          ? "Reviewers see incident status, timeline summaries, and 72-hour deadline compliance without sensitive breach details or internal root-cause notes."
          : "Hide internal root-cause and lessons-learned notes from audit reviewers."}
        value={redactRestrictedFields}
        onChange={(checked) => { setRedactRestrictedFields(checked); write.clearError(); }}
        isDisabled={write.busy}
      />
    </FormDialog>
  );
}

/**
 * Single-fact dialogs invoked from MoreMenu (DESIGN-GATE check 3, DESIGN.md 1.6):
 * Change owner, Change severity, Change status / Reopen, and Pin to audit engagement.
 */
export function SingleFactDialogs({
  nextState,
  access,
  action,
  incident,
  settings,
  onClose,
  onSaved,
  onAccessChange,
}: SingleFactDialogsProps) {
  const activeDialog = useMemo(
    () => (action && incident ? { action, incident } : null),
    [action, incident],
  );

  return (
    <OverlayPresence value={activeDialog}>
      {(active) => {
        switch (active.action) {
          case "owner":
            return (
              <ChangeOwnerDialog
                key={`owner:${active.incident.id}`}
                access={access}
                incident={active.incident}
                onClose={onClose}
                onSaved={onSaved}
                onAccessChange={onAccessChange}
              />
            );
          case "severity":
            return (
              <ChangeSeverityDialog
                key={`severity:${active.incident.id}`}
                access={access}
                incident={active.incident}
                settings={settings}
                onClose={onClose}
                onSaved={onSaved}
                onAccessChange={onAccessChange}
              />
            );
          case "state":
            return (
              <ChangeStateDialog
                nextState={nextState}
                key={`state:${active.incident.id}`}
                access={access}
                incident={active.incident}
                onClose={onClose}
                onSaved={onSaved}
                onAccessChange={onAccessChange}
              />
            );
          case "engagement":
            return (
              <PinEngagementDialog
                key={`engagement:${active.incident.id}`}
                access={access}
                incident={active.incident}
                onClose={onClose}
                onSaved={onSaved}
                onAccessChange={onAccessChange}
              />
            );
        }
      }}
    </OverlayPresence>
  );
}
