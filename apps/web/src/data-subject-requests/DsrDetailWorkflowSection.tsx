import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { type ApiError, isAuthError } from "../shared/apiError";
import { scopeKinds } from "../program-scope/transport";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import {
  Actions,
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  Region,
  Rows,
  RowWithAction,
  TightStack,
} from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { meets } from "../workspace-session/capabilities";
import { dsrErrorMessage, updateDataSubjectRequestWorkflow } from "./api";
import { DsrArt19Text, DsrSystemExecutionText } from "./DsrStatus";
import {
  ART19_STATUS_LABELS,
  canAcceptDsr,
  DSR_ART19_STATUSES,
  DSR_SYSTEM_EXECUTION_STATUSES,
  DSR_TEXT_MAX,
  isDsrClosed,
  isIdentityVerifiedForAcceptance,
  openSystemTaskCount,
  requiresSystemTasks,
  SYSTEM_EXECUTION_LABELS,
  todayUtcDate,
} from "./format";
import type {
  DataSubjectRequestDetail,
  DsrAffectedSystem,
  DsrArt19Status,
  DsrSystemExecutionStatus,
  DsrWorkflowSteps,
} from "./types";

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function asIsoDate(value: string): ISODateString | undefined {
  return ISO_DATE_RE.test(value) && Number.isFinite(Date.parse(`${value}T00:00:00Z`))
    ? (value as ISODateString)
    : undefined;
}

const WORKFLOW_STEP_DEFS: ReadonlyArray<{
  key: keyof DsrWorkflowSteps;
  title: string;
  guidance: string;
}> = [
  {
    key: "intakeDone",
    title: "1. Intake and role check",
    guidance: "Confirm UTC receipt date, rights requested, and controller or processor role.",
  },
  {
    key: "verificationDone",
    title: "2. Identity verification and scope",
    guidance: "Verify identity proportionally under GDPR Art. 12(6) and clarify broad scope if needed.",
  },
  {
    key: "assessmentDone",
    title: "3. Exemption and extension check",
    guidance: "Screen statutory exemptions and decide within month 1 whether an Art. 12(3) extension applies.",
  },
  {
    key: "executionDone",
    title: "4. Discovery, execution, and Art. 19 notice",
    guidance: "Complete actions across affected systems, redact third-party data, and notify downstream recipients.",
  },
  {
    key: "deliveryDone",
    title: "5. Secure delivery and closure",
    guidance: "Deliver the response securely within the statutory deadline and retain a privacy-minimized record.",
  },
];

function scopeKindLabel(kind: string): string {
  if (Object.hasOwn(scopeKinds, kind)) return scopeKinds[kind as keyof typeof scopeKinds];
  const spaced = kind.replaceAll("_", " ").trim();
  return spaced ? `${spaced[0]!.toUpperCase()}${spaced.slice(1)}` : kind;
}

type SystemDraft = {
  scopeEntryId: string;
  name: string;
  executionStatus: DsrSystemExecutionStatus;
  completedOn: string;
  note: string;
  hasTask: boolean;
};

type WorkflowDraft = {
  steps: DsrWorkflowSteps;
  art19Status: DsrArt19Status;
  art19NotifiedOn: string;
  art19RecipientsNote: string;
  thirdPartyRedacted: boolean;
  systems: SystemDraft[];
};

function initialWorkflowDraft(request: DataSubjectRequestDetail): WorkflowDraft {
  return {
    steps: { ...request.steps },
    art19Status: request.art19NoticeStatus,
    art19NotifiedOn: request.art19NotifiedOn ?? "",
    art19RecipientsNote: request.art19RecipientsNote ?? "",
    thirdPartyRedacted: request.thirdPartyRightsRedacted,
    systems: request.affectedSystems.map((system) => ({
      scopeEntryId: system.scopeEntryId,
      name: system.name,
      executionStatus: system.executionStatus,
      completedOn: system.completedOn ?? "",
      note: system.note ?? "",
      hasTask: system.remediationTask != null,
    })),
  };
}

/**
 * Multi-field workflow editor hosted in `FormDrawer` (DESIGN.md §1.1 & §1.6) with dirty-close
 * confirmation, clearable Art. 19 fields, and per-system completion tracking.
 */
function UpdateWorkflowDrawer({
  access,
  request,
  onClose,
  onSaved,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [opened] = useState<WorkflowDraft>(() => initialWorkflowDraft(request));
  const [steps, setSteps] = useState<DsrWorkflowSteps>(opened.steps);
  const [art19Status, setArt19Status] = useState<DsrArt19Status>(opened.art19Status);
  const [art19NotifiedOn, setArt19NotifiedOn] = useState(opened.art19NotifiedOn);
  const [art19RecipientsNote, setArt19RecipientsNote] = useState(opened.art19RecipientsNote);
  const [thirdPartyRedacted, setThirdPartyRedacted] = useState(opened.thirdPartyRedacted);
  const [systems, setSystems] = useState<SystemDraft[]>(opened.systems);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const formRef = useRef<HTMLFormElement>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const isDirty =
    steps.intakeDone !== opened.steps.intakeDone
    || steps.verificationDone !== opened.steps.verificationDone
    || steps.assessmentDone !== opened.steps.assessmentDone
    || steps.executionDone !== opened.steps.executionDone
    || steps.deliveryDone !== opened.steps.deliveryDone
    || art19Status !== opened.art19Status
    || art19NotifiedOn !== opened.art19NotifiedOn
    || art19RecipientsNote !== opened.art19RecipientsNote
    || thirdPartyRedacted !== opened.thirdPartyRedacted
    || systems.some((item, index) => {
      const prior = opened.systems[index];
      return !prior
        || item.executionStatus !== prior.executionStatus
        || item.completedOn !== prior.completedOn
        || item.note !== prior.note;
    });

  const art19DateError = request.art19Applicable && art19Status === "sent" && art19NotifiedOn !== ""
    ? !asIsoDate(art19NotifiedOn)
      ? "Enter a valid UTC notification date."
      : art19NotifiedOn < request.receivedOn
        ? `Notification date cannot be before receipt (${formatDate(request.receivedOn)}).`
        : ""
    : "";

  function updateSystem(scopeEntryId: string, patch: Partial<SystemDraft>) {
    setSystems((current) =>
      current.map((item) => (item.scopeEntryId === scopeEntryId ? { ...item, ...patch } : item)),
    );
    setError("");
  }

  async function submit() {
    setSubmitted(true);
    if (busy || art19DateError) return;
    setBusy(true);
    setError("");
    const next = new AbortController();
    controller.current = next;
    try {
      const changedSystems = systems.filter((system) => {
        const prior = opened.systems.find((entry) => entry.scopeEntryId === system.scopeEntryId);
        return !prior
          || system.executionStatus !== prior.executionStatus
          || system.completedOn !== prior.completedOn
          || system.note.trim() !== prior.note.trim();
      });
      const response = await updateDataSubjectRequestWorkflow(
        access,
        request.id,
        {
          ...steps,
          ...(request.art19Applicable ? {
            art19NoticeStatus: art19Status,
            art19RecipientsNote: art19RecipientsNote.trim() || null,
            art19NotifiedOn: art19Status === "sent" && asIsoDate(art19NotifiedOn) ? art19NotifiedOn : null,
          } : {}),
          thirdPartyRightsRedacted: thirdPartyRedacted,
          ...(changedSystems.length > 0 ? {
            systemUpdates: changedSystems.map((system) => ({
              scopeEntryId: system.scopeEntryId,
              executionStatus: system.executionStatus,
              completedOn: system.executionStatus === "completed"
                ? (asIsoDate(system.completedOn) ? system.completedOn : (todayUtcDate() >= request.receivedOn ? todayUtcDate() : request.receivedOn))
                : null,
              note: system.note.trim() || null,
            })),
          } : {}),
        },
        next.signal,
      );
      if (next.signal.aborted) return;
      onSaved(response.request, "Workflow progress updated.");
    } catch (failure) {
      if (next.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      setError(dsrErrorMessage(failure, "Workflow progress could not be updated. Try again."));
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  return (
    <FormDrawer
      title="Update workflow progress"
      subtitle={request.requesterRef}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save workflow"
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      formRef={formRef}
    >
      <PeekBlock title="Five-step DSR workflow">
        {WORKFLOW_STEP_DEFS.map((step) => (
          <CheckboxInput
            key={step.key}
            label={step.title}
            description={step.guidance}
            value={steps[step.key]}
            onChange={(checked) => {
              setSteps((current) => ({ ...current, [step.key]: checked }));
              setError("");
            }}
            isDisabled={busy}
          />
        ))}
      </PeekBlock>

      <Divider />

      <CheckboxInput
        label="Third-party rights and personal data redacted"
        description="Confirm other individuals' personal data and secrets were redacted (GDPR Art. 15(4))."
        value={thirdPartyRedacted}
        onChange={(checked) => { setThirdPartyRedacted(checked); setError(""); }}
        isDisabled={busy}
      />

      {request.art19Applicable && (
        <>
          <Selector
            label="Article 19 recipient notice"
            value={art19Status}
            options={DSR_ART19_STATUSES.map((value) => ({
              value,
              label: ART19_STATUS_LABELS[value],
            }))}
            onChange={(value) => {
              if (value) {
                setArt19Status(value as DsrArt19Status);
                setError("");
              }
            }}
            isDisabled={busy}
          />
          {art19Status === "sent" && (
            <DateField
              label="Recipients notified on (UTC)"
              isOptional
              presentation="native"
              value={asIsoDate(art19NotifiedOn)}
              onChange={(value) => { setArt19NotifiedOn(value ?? ""); setError(""); }}
              status={submitted && art19DateError ? { type: "error", message: art19DateError } : undefined}
              isDisabled={busy}
            />
          )}
          <TextArea
            label="Article 19 recipient note"
            isOptional
            description="Subprocessors or recipients notified of rectification, erasure, or restriction."
            value={art19RecipientsNote}
            onChange={(value) => { setArt19RecipientsNote(value); setError(""); }}
            rows={2}
            maxLength={DSR_TEXT_MAX}
            isDisabled={busy}
          />
        </>
      )}

      {systems.length > 0 && (
        <>
          <Divider />
          <PeekBlock title="Affected system execution">
            <ContentStack>
              {systems.map((system) => (
                <TightStack key={system.scopeEntryId}>
                  <Selector
                    label={system.name}
                    description={system.hasTask
                      ? "Status updates automatically when the linked remediation task closes."
                      : undefined}
                    value={system.executionStatus}
                    options={DSR_SYSTEM_EXECUTION_STATUSES.map((value) => ({
                      value,
                      label: SYSTEM_EXECUTION_LABELS[value],
                    }))}
                    onChange={(value) => {
                      if (value && !system.hasTask) {
                        updateSystem(system.scopeEntryId, {
                          executionStatus: value as DsrSystemExecutionStatus,
                          completedOn: value === "completed"
                            ? (system.completedOn || (todayUtcDate() >= request.receivedOn ? todayUtcDate() : request.receivedOn))
                            : "",
                        });
                      }
                    }}
                    isDisabled={busy || system.hasTask}
                  />
                  <TextInput
                    label={`${system.name} execution note`}
                    isOptional
                    value={system.note}
                    onChange={(value) => updateSystem(system.scopeEntryId, { note: value })}
                    isDisabled={busy}
                  />
                </TightStack>
              ))}
            </ContentStack>
          </PeekBlock>
        </>
      )}
    </FormDrawer>
  );
}

export type DsrDetailWorkflowSectionProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  canManage: boolean;
  onEditRequest?: () => void;
  onOpenTask: (taskId: string) => void;
  onReassignSystemTask: (system: DsrAffectedSystem) => void;
  onCloseSystemTask: (system: DsrAffectedSystem) => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * 5-step GDPR DSR workflow checklist, Art. 19 recipient notification check,
 * third-party redaction safeguard, and affected program scope systems (unframed, aligned on left edge).
 */
export function DsrDetailWorkflowSection({
  access,
  request,
  canManage,
  onEditRequest,
  onOpenTask,
  onReassignSystemTask,
  onCloseSystemTask,
  onSaved,
  onAccessChange,
}: DsrDetailWorkflowSectionProps) {
  const [editing, setEditing] = useState(false);
  const closed = isDsrClosed(request);
  const isInternalMember = meets(access, "any_internal_member");
  const canReadAllTasks = meets(access, "contribution:workspace");
  const canReadAssignedTasks = meets(access, "contribution:assigned_work");
  const completedSteps = WORKFLOW_STEP_DEFS.filter((step) => request.steps[step.key]).length;
  const linkedTaskCount = request.affectedSystems.filter((system) => system.remediationTask != null).length;
  const openTasks = openSystemTaskCount(request);
  const closedTasks = linkedTaskCount - openTasks;
  const eligibleToAccept = canManage && canAcceptDsr(request);
  const needsAcceptance = canManage && !closed && !request.acceptedAt && requiresSystemTasks(request.requestTypes);
  const acceptanceHint = needsAcceptance && !eligibleToAccept
    ? request.clockPaused
      ? "Resume the identity-verification pause before accepting this request."
      : !isIdentityVerifiedForAcceptance(request.identityVerificationStatus)
        ? "Verify the requester's identity before accepting this request to open per-system remediation tasks."
        : request.affectedSystems.length === 0
          ? "Link affected systems before accepting this request."
          : null
    : null;

  const actions = canManage && !closed ? (
    <Button label="Update workflow" variant="secondary" onClick={() => setEditing(true)} />
  ) : undefined;

  return (
    <Region
      title="Workflow steps and affected systems"
      meta={`${completedSteps} of ${WORKFLOW_STEP_DEFS.length} steps done`}
      actions={actions}
    >
      <ContentStack>
        <Rows aria-label="DSR workflow steps">
          {WORKFLOW_STEP_DEFS.map((step) => {
            const done = request.steps[step.key];
            return (
              <ListItem
                key={step.key}
                label={<Text>{step.title}</Text>}
                description={<Text color="secondary">{step.guidance}</Text>}
                endContent={
                  <StatusMark
                    form={done ? "done" : "plain"}
                    label={done ? "Done" : "Pending"}
                  />
                }
              />
            );
          })}
        </Rows>

        <TightStack>
          <Heading level={3} weight="semibold">Article 19 recipient notice and safeguards</Heading>
          <Facts placement="page">
            <MetadataListItem label="Article 19 notice">
              <DsrArt19Text status={request.art19NoticeStatus} />
            </MetadataListItem>
            {request.art19Applicable && request.art19NotifiedOn && (
              <MetadataListItem label="Notified on">
                <DateText value={request.art19NotifiedOn} />
              </MetadataListItem>
            )}
            <MetadataListItem label="Third-party redaction">
              <StatusMark
                form={request.thirdPartyRightsRedacted ? "on" : "plain"}
                label={request.thirdPartyRightsRedacted ? "Confirmed" : "Not confirmed"}
              />
            </MetadataListItem>
          </Facts>
          {request.art19Applicable && request.art19RecipientsNote && (
            <WrittenText>{request.art19RecipientsNote}</WrittenText>
          )}
        </TightStack>

        <TightStack>
          <Heading level={3} weight="semibold">Affected systems</Heading>
          {request.acceptedAt && (
            <InlineFacts>
              <InlineFact>Accepted <DateText value={request.acceptedAt} /></InlineFact>
              {request.acceptedBy && (
                <InlineFact><Person person={request.acceptedBy} inline size="supporting" /></InlineFact>
              )}
              {linkedTaskCount > 0 && (
                <InlineFact>
                  {openTasks === 0
                    ? `All ${linkedTaskCount} system ${linkedTaskCount === 1 ? "task" : "tasks"} closed`
                    : `${closedTasks} of ${linkedTaskCount} system ${linkedTaskCount === 1 ? "task" : "tasks"} closed`}
                </InlineFact>
              )}
            </InlineFacts>
          )}
          {acceptanceHint && <Text color="secondary">{acceptanceHint}</Text>}
          {request.affectedSystems.length === 0 ? (
            <ContentStack>
              <Text color="secondary">
                {!closed && canManage
                  ? "No affected systems linked yet."
                  : "No affected systems recorded."}
              </Text>
              {!closed && canManage && onEditRequest && (
                <Actions>
                  <Button label="Link affected systems" variant="secondary" onClick={onEditRequest} />
                </Actions>
              )}
            </ContentStack>
          ) : (
            <Rows aria-label="Affected systems">
              {request.affectedSystems.map((system) => {
                const task = system.remediationTask ?? null;
                if (!task) {
                  return (
                    <ListItem
                      key={system.scopeEntryId}
                      label={(
                        <InlineRow>
                          <Text>{system.name}</Text>
                          <DsrSystemExecutionText status={system.executionStatus} />
                        </InlineRow>
                      )}
                      description={(
                        <ItemLines>
                          <InlineFacts>
                            <InlineFact>{scopeKindLabel(system.kind)}</InlineFact>
                            {system.completedOn && (
                              <InlineFact>Completed <DateText value={system.completedOn} /></InlineFact>
                            )}
                          </InlineFacts>
                          {system.note && <WrittenText>{system.note}</WrittenText>}
                        </ItemLines>
                      )}
                    />
                  );
                }

                const taskOpen = task.status === "open";
                const taskActive = task.status === "open" || task.status === "fixed";
                const canOpenTask = canReadAllTasks || (canReadAssignedTasks && task.owner?.id === access.memberId);
                const canManageOpenTask = canManage && !closed && taskOpen;
                const closureNoteMatches = Boolean(
                  task.closureNote && system.note && task.closureNote.trim() === system.note.trim(),
                );

                return (
                  <ListItem
                    key={system.scopeEntryId}
                    label={(
                      <RowWithAction
                        summary={(
                          <TightStack>
                            <InlineRow>
                              <Text>{system.name}</Text>
                              <RemediationStatusText
                                status={task.status}
                                closedByDecision={task.status === "verified" && Boolean(task.closureNote)}
                              />
                            </InlineRow>
                            <InlineFacts>
                              <InlineFact>{scopeKindLabel(system.kind)}</InlineFact>
                              <InlineFact>
                                <Person
                                  person={taskOpen && task.unowned ? null : task.owner}
                                  operator={taskActive && task.unowned && isInternalMember ? false : undefined}
                                  inline
                                  size="supporting"
                                />
                              </InlineFact>
                              {task.dueOn && (
                                <InlineFact>
                                  <DueText
                                    date={task.dueOn}
                                    state={task.status === "verified" ? "none" : task.overdue ? "overdue" : "none"}
                                    prefix={task.status === "verified" || !task.overdue ? "Due" : undefined}
                                  />
                                </InlineFact>
                              )}
                              {system.completedOn && (
                                <InlineFact>Completed <DateText value={system.completedOn} /></InlineFact>
                              )}
                            </InlineFacts>
                            {system.note && <WrittenText>{system.note}</WrittenText>}
                            {task.closureNote && !closureNoteMatches && <WrittenText>{task.closureNote}</WrittenText>}
                          </TightStack>
                        )}
                        action={canOpenTask ? (
                          <>
                            <Button
                              label={task.status === "fixed" ? "Review fix" : "Open task"}
                              variant="secondary"
                              onClick={() => onOpenTask(task.id)}
                            />
                            {canManageOpenTask && (
                              <MoreMenu
                                label={`More actions for ${system.name} task`}
                                alignment="end"
                                items={[
                                  {
                                    id: "reassign",
                                    label: "Change assignee",
                                    onClick: () => onReassignSystemTask(system),
                                  },
                                  {
                                    id: "close",
                                    label: "Close task with note",
                                    onClick: () => onCloseSystemTask(system),
                                  },
                                ]}
                              />
                            )}
                          </>
                        ) : undefined}
                      />
                    )}
                  />
                );
              })}
            </Rows>
          )}
        </TightStack>
      </ContentStack>

      <OverlayPresence value={editing}>
        <UpdateWorkflowDrawer
          access={access}
          request={request}
          onClose={() => setEditing(false)}
          onSaved={(updated, message) => {
            setEditing(false);
            onSaved(updated, message);
          }}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
    </Region>
  );
}
