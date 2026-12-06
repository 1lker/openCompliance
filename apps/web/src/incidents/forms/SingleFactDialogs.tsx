import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { ApiError, type WorkspaceAccess } from "../../api";
import { listAuditEngagements } from "../../audit-engagements/transport";
import type { AuditEngagement } from "../../audit-engagements/types";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { formatDate } from "../../ui/format";
import { PersonPicker } from "../../ui/pickers/PersonPicker";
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
  type CsfFunction,
  type IncidentDetail,
  type IncidentSettings,
  type IncidentSeverity,
  type IncidentState,
  type IncidentSummary,
} from "../types";
import {
  focusFirstInvalid,
  isValidOptionalText,
  isValidText,
  MAX_TEXT_CHARS,
  severityOptions,
  trimText,
  useIncidentWrite,
} from "./formHelpers";

export type SingleFactAction = "owner" | "severity" | "state" | "engagement";

export interface SingleFactDialogsProps {
  access: WorkspaceAccess;
  action: SingleFactAction | null;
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

const stateOptions = NON_CLOSED_STATES.map((value) => ({
  value,
  label: INCIDENT_STATE_LABELS[value],
}));

const reopenStateOptions = REOPEN_STATES.map((value) => ({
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

  function close() {
    if (!write.busy) onClose();
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form">
      <form ref={formRef} noValidate onSubmit={submit} onChange={write.clearError}>
        <Layout
          header={(
            <DialogHeader
              title="Change owner"
              subtitle={`${incident.reference} · ${incident.title}`}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {write.error && <Banner status="error" role="alert" title={write.error} />}
                <PersonPicker
                  access={access}
                  role="operator"
                  label="Owner"
                  value={ownerMemberId}
                  onChange={(value) => { setOwnerMemberId(value); setProblem(null); }}
                  onAuthFailure={onAccessChange}
                  knownPeople={[incident.owner]}
                  isRequired
                  isDisabled={write.busy}
                  width="100%"
                  status={fieldStatus(problem, "owner")}
                />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={write.busy} onClick={close} />
                <Button type="submit" label="Save owner" variant="primary" isLoading={write.busy} isDisabled={write.busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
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

  function close() {
    if (!write.busy) onClose();
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form">
      <form ref={formRef} noValidate onSubmit={submit} onChange={write.clearError}>
        <Layout
          header={(
            <DialogHeader
              title="Change severity"
              subtitle={`${incident.reference} · ${incident.title}`}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {write.error && <Banner status="error" role="alert" title={write.error} />}
                <Selector
                  label="Severity"
                  options={options}
                  value={severity}
                  onChange={(value) => { if (isSeverity(value)) setSeverity(value); }}
                  isDisabled={write.busy}
                  width="100%"
                />
                <TextArea
                  label="Reason"
                  description="Optional note recorded in the timeline."
                  value={reason}
                  onChange={(value) => { setReason(value); setProblem(null); }}
                  rows={2}
                  maxLength={MAX_TEXT_CHARS}
                  isOptional
                  isDisabled={write.busy}
                  status={fieldStatus(problem, "reason")}
                />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={write.busy} onClick={close} />
                <Button type="submit" label="Save severity" variant="primary" isLoading={write.busy} isDisabled={write.busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

function ChangeStateDialog({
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
  const reopening = incident.state === "closed";
  const [state, setState] = useState<Exclude<IncidentState, "closed">>(
    incident.state === "closed" ? "investigating" : incident.state,
  );
  const [csfFunction, setCsfFunction] = useState<CsfFunction | null>(incident.csfFunction);
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<FieldProblem<"reason"> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  function close() {
    if (!write.busy) onClose();
  }

  function validateReason(): FieldProblem<"reason"> | null {
    if (reopening) {
      return isValidText(reason, MAX_TEXT_CHARS)
        ? null
        : { field: "reason", message: "Enter a reason to reopen this closed incident." };
    }
    return isValidOptionalText(reason, MAX_TEXT_CHARS)
      ? null
      : { field: "reason", message: `Use up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.` };
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form">
      <form ref={formRef} noValidate onSubmit={submit} onChange={write.clearError}>
        <Layout
          header={(
            <DialogHeader
              title={reopening ? "Reopen incident" : "Change status"}
              subtitle={`${incident.reference} · ${incident.title}`}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {write.error && <Banner status="error" role="alert" title={write.error} />}
                <Selector
                  label="Status"
                  description={
                    reopening
                      ? "Reopening returns a closed incident to Open or Investigating."
                      : "To close an incident with root cause and corrective actions, use Close incident."
                  }
                  options={reopening ? reopenStateOptions : stateOptions}
                  value={state}
                  onChange={(value) => { if (isNonClosedState(value)) setState(value); }}
                  isDisabled={write.busy}
                  width="100%"
                />
                <Selector
                  label="NIST CSF 2.0 function"
                  options={csfOptions}
                  value={csfFunction}
                  onChange={(value) => setCsfFunction(isCsfFunction(value) ? value : null)}
                  hasClear
                  isOptional
                  isDisabled={write.busy}
                  width="100%"
                />
                <TextArea
                  label="Reason"
                  description={
                    reopening
                      ? "Required when reopening a closed incident; recorded in the timeline."
                      : "Optional note recorded in the timeline."
                  }
                  value={reason}
                  onChange={(value) => { setReason(value); setProblem(null); }}
                  onBlur={() => { if (reopening || reason.trim()) setProblem(validateReason()); }}
                  rows={2}
                  maxLength={MAX_TEXT_CHARS}
                  isOptional={!reopening}
                  isDisabled={write.busy}
                  status={fieldStatus(problem, "reason")}
                />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={write.busy} onClick={close} />
                <Button
                  type="submit"
                  label={reopening ? "Reopen incident" : "Save status"}
                  variant="primary"
                  isLoading={write.busy}
                  isDisabled={write.busy}
                />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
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
      description: `${formatDate(engagement.periodFrom)} – ${formatDate(engagement.periodUntil)}`,
    })),
    [availableEngagements],
  );

  function close() {
    if (!write.busy) onClose();
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form">
      <form ref={formRef} noValidate onSubmit={submit} onChange={write.clearError}>
        <Layout
          header={(
            <DialogHeader
              title="Pin to audit engagement"
              subtitle={`${incident.reference} · ${incident.title}`}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {write.error && <Banner status="error" role="alert" title={write.error} />}
                {loadError && (
                  <Banner
                    status="error"
                    role="alert"
                    title={loadError}
                    endContent={(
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
                  <VStack gap={2} role="status" aria-label="Loading audit engagements">
                    <Skeleton width="100%" height="var(--spacing-10)" />
                  </VStack>
                ) : availableOptions.length === 0 ? (
                  !loadError && (
                    <Text type="supporting" color="secondary">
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
                    }}
                    isDisabled={write.busy}
                    width="100%"
                    status={fieldStatus(problem, "engagement")}
                  />
                )}
                {(pageNumber > 1 || nextAfter !== null) && (
                  <Pagination
                    variant="none"
                    label="Audit engagement pages"
                    page={pageNumber}
                    hasMore={nextAfter !== null}
                    isDisabled={write.busy || loading}
                    onChange={goToPage}
                  />
                )}
                <CheckboxInput
                  label="Redact restricted breach fields for reviewers"
                  description="Enabled by default. Reviewers see incident status, timeline summaries, and 72-hour deadline compliance without sensitive breach details."
                  value={redactRestrictedFields}
                  onChange={setRedactRestrictedFields}
                  isDisabled={write.busy}
                />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={write.busy} onClick={close} />
                <Button
                  type="submit"
                  label="Pin to engagement"
                  variant="primary"
                  isLoading={write.busy}
                  isDisabled={write.busy || loading || availableOptions.length === 0}
                />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

/**
 * Single-fact dialogs invoked from MoreMenu (DESIGN-GATE check 3, DESIGN.md 1.6):
 * Change owner, Change severity, Change status / Reopen, and Pin to audit engagement.
 */
export function SingleFactDialogs({
  access,
  action,
  incident,
  settings,
  onClose,
  onSaved,
  onAccessChange,
}: SingleFactDialogsProps) {
  if (!action || !incident) return null;
  switch (action) {
    case "owner":
      return (
        <ChangeOwnerDialog
          key={`owner:${incident.id}`}
          access={access}
          incident={incident}
          onClose={onClose}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      );
    case "severity":
      return (
        <ChangeSeverityDialog
          key={`severity:${incident.id}`}
          access={access}
          incident={incident}
          settings={settings}
          onClose={onClose}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      );
    case "state":
      return (
        <ChangeStateDialog
          key={`state:${incident.id}`}
          access={access}
          incident={incident}
          onClose={onClose}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      );
    case "engagement":
      return (
        <PinEngagementDialog
          key={`engagement:${incident.id}`}
          access={access}
          incident={incident}
          onClose={onClose}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      );
  }
}
