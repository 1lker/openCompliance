import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { type ApiError, isAuthError } from "../shared/apiError";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { DateField } from "../ui/DateField";
import { DescriptionTip } from "../ui/DescriptionTip";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  ListRow,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { meets } from "../workspace-session/capabilities";
import { dsrErrorKey, getDataSubjectRequest, updateDataSubjectRequestWorkflow } from "./api";
import { DsrArt19Text, DsrSystemExecutionText } from "./DsrStatus";
import { EmptyState } from "../ui/states";
import {
  scopeKindLabel,
  formatDate,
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
import { DSR_SECTION_IDS } from "./sections";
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
  titleKey: string;
  guidanceKey: string;
}> = [
  {
    key: "intakeDone",
    titleKey: "dsr.intakeStep",
    guidanceKey: "dsr.intakeHint",
  },
  {
    key: "verificationDone",
    titleKey: "dsr.verificationStep",
    guidanceKey: "dsr.stepVerificationHint",
  },
  {
    key: "assessmentDone",
    titleKey: "dsr.assessmentStep",
    guidanceKey: "dsr.assessmentHint",
  },
  {
    key: "executionDone",
    titleKey: "dsr.executionStep",
    guidanceKey: "dsr.executionHint",
  },
  {
    key: "deliveryDone",
    titleKey: "dsr.deliveryStep",
    guidanceKey: "dsr.deliveryHint",
  },
];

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

type WorkflowValues = Record<string, string | boolean>;

/** The draft with each step and each system's fields apart, so that a merge keeps a colleague's change beside ours. */
function workflowValues({ steps, systems, ...fields }: WorkflowDraft): WorkflowValues {
  return Object.assign({ ...steps, ...fields }, ...systems.map((system) => ({
    [`${system.scopeEntryId}.executionStatus`]: system.executionStatus,
    [`${system.scopeEntryId}.completedOn`]: system.completedOn,
    [`${system.scopeEntryId}.note`]: system.note,
  })));
}

/** `values` as a draft with the systems that `saved` lists. */
function draftFromValues(values: WorkflowValues, saved: WorkflowDraft): WorkflowDraft {
  const pick = <T extends object>(fields: T, prefix = ""): T =>
    Object.fromEntries(Object.entries(fields).map(([key, value]) => [key, values[prefix + key] ?? value])) as T;
  const { steps, systems, ...fields } = saved;
  return {
    ...pick(fields),
    steps: pick(steps),
    systems: systems.map((system) => pick(system, `${system.scopeEntryId}.`)),
  };
}

/** The fields the form shows, as the notice of a refused save names them. A system's task sets its status. */
function shownFields(request: DataSubjectRequestDetail): SavedField<WorkflowValues>[] {
  const text = (value: unknown) => (value ? String(value) : translate("dsr.notSet"));
  return [
    ...WORKFLOW_STEP_DEFS.map(({ key, titleKey }): SavedField<WorkflowValues> => ({
      key, label: translate(titleKey), show: (values) => translate(values[key] ? "dsr.done" : "dsr.pending"),
    })),
    {
      key: "thirdPartyRedacted",
      label: translate("dsr.thirdPartyRedacted"),
      show: (values) => translate(values.thirdPartyRedacted ? "dsr.confirmed" : "dsr.unconfirmed"),
    },
    ...(request.art19Applicable ? [
      {
        key: "art19Status",
        label: translate("dsr.article19Notice"),
        show: (values: WorkflowValues) => ART19_STATUS_LABELS[values.art19Status as DsrArt19Status],
      },
      {
        key: "art19NotifiedOn",
        label: translate("dsr.recipientsNotified"),
        show: (values: WorkflowValues) => (values.art19NotifiedOn ? <DateText value={String(values.art19NotifiedOn)} /> : text("")),
      },
      { key: "art19RecipientsNote", label: translate("dsr.recipientNote"), show: (values: WorkflowValues) => text(values.art19RecipientsNote) },
    ] : []),
    ...request.affectedSystems.flatMap(({ scopeEntryId, name, remediationTask }) => {
      const status = `${scopeEntryId}.executionStatus`;
      const note = `${scopeEntryId}.note`;
      return [
        ...(remediationTask ? [] : [{
          key: status,
          label: name,
          show: (values: WorkflowValues) => SYSTEM_EXECUTION_LABELS[values[status] as DsrSystemExecutionStatus],
        }]),
        { key: note, label: translate("dsr.executionNote", { name }), show: (values: WorkflowValues) => text(values[note]) },
      ];
    }),
  ];
}

/**
 * Multi-field workflow editor hosted in `FormDrawer` (DESIGN.md §1.1 & §1.6) with dirty-close
 * confirmation, clearable Art. 19 fields, and per-system completion tracking.
 */
function UpdateWorkflowDrawer({
  access,
  request: current,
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
  const { t } = useTranslation("privacy");
  // The request as the form opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [request, setRequest] = useState(current);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [opened, setOpened] = useState<WorkflowDraft>(() => initialWorkflowDraft(request));
  const [steps, setSteps] = useState<DsrWorkflowSteps>(opened.steps);
  const [art19Status, setArt19Status] = useState<DsrArt19Status>(opened.art19Status);
  const [art19NotifiedOn, setArt19NotifiedOn] = useState(opened.art19NotifiedOn);
  const [art19RecipientsNote, setArt19RecipientsNote] = useState(opened.art19RecipientsNote);
  const [thirdPartyRedacted, setThirdPartyRedacted] = useState(opened.thirdPartyRedacted);
  const [systems, setSystems] = useState<SystemDraft[]>(opened.systems);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const formRef = useRef<HTMLFormElement>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const draft: WorkflowDraft = { steps, art19Status, art19NotifiedOn, art19RecipientsNote, thirdPartyRedacted, systems };
  const openedValues = workflowValues(opened);
  const isDirty = hasSavedChanges(openedValues, workflowValues(draft), Object.keys(openedValues));

  const art19DateError = request.art19Applicable && art19Status === "sent" && art19NotifiedOn !== ""
    ? !asIsoDate(art19NotifiedOn)
      ? t("dsr.invalidNoticeDateUtc")
      : art19NotifiedOn < request.receivedOn
        ? t("dsr.noticeBefore", { date: formatDate(request.receivedOn) })
        : art19NotifiedOn > todayUtcDate()
          ? t("dsr.dateAfterToday")
          : ""
    : "";

  function updateSystem(scopeEntryId: string, patch: Partial<SystemDraft>) {
    setSystems((current) =>
      current.map((item) => (item.scopeEntryId === scopeEntryId ? { ...item, ...patch } : item)),
    );
    setErrorKey("");
  }

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: DataSubjectRequestDetail) {
    const next = initialWorkflowDraft(saved);
    const merged = mergeSavedChanges(openedValues, workflowValues(next), workflowValues(draft), shownFields(saved));
    const mergedDraft = draftFromValues(merged.draft, next);
    setRequest(saved);
    setOpened(next);
    setSteps(mergedDraft.steps);
    setArt19Status(mergedDraft.art19Status);
    setArt19NotifiedOn(mergedDraft.art19NotifiedOn);
    setArt19RecipientsNote(mergedDraft.art19RecipientsNote);
    setThirdPartyRedacted(mergedDraft.thirdPartyRedacted);
    setSystems(mergedDraft.systems);
    setSavedChanges(merged.changes);
  }

  async function submit() {
    setSubmitted(true);
    setSavedChanges([]);
    if (busy || art19DateError) return;
    setBusy(true);
    setErrorKey("");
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
      const response = await saveOverRead({
        opened: request,
        save: (read) => updateDataSubjectRequestWorkflow(
          access,
          read.id,
          {
            expectedUpdatedAt: read.updatedAt,
            ...steps,
            ...(request.art19Applicable ? {
              art19NoticeStatus: art19Status,
              art19RecipientsNote: art19RecipientsNote.trim() || null,
              art19NotifiedOn: art19Status === "sent" && asIsoDate(art19NotifiedOn) ? art19NotifiedOn : null,
            } : {}),
            thirdPartyRightsRedacted: thirdPartyRedacted,
            ...(changedSystems.length > 0 ? {
              systemUpdates: changedSystems.map((system) => {
                const byTask = read.affectedSystems.find((entry) => entry.scopeEntryId === system.scopeEntryId && entry.remediationTask);
                const status = byTask?.executionStatus ?? system.executionStatus;
                const completedOn = byTask?.completedOn ?? system.completedOn;
                return {
                  scopeEntryId: system.scopeEntryId,
                  executionStatus: status,
                  completedOn: status === "completed"
                    ? (asIsoDate(completedOn) ? completedOn : (todayUtcDate() >= request.receivedOn ? todayUtcDate() : request.receivedOn))
                    : null,
                  note: system.note.trim() || null,
                };
              }),
            } : {}),
          },
          next.signal,
        ),
        reload: async () => (await getDataSubjectRequest(request.id, next.signal)).request,
        changesForm: (saved) => hasSavedChanges(
          openedValues, workflowValues(initialWorkflowDraft(saved)), shownFields(saved).map(({ key }) => key),
        ),
      });
      if (next.signal.aborted) return;
      onSaved(response.request, translate("dsr.workflowSaved"));
    } catch (failure) {
      if (next.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof RecordChangedError) {
        showSavedChanges(failure.saved);
        return;
      }
      setErrorKey(dsrErrorKey(failure, "dsr.workflowFailed"));
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  return (
    <FormDrawer
      cancelLabel={t("actions.cancel")}
      title={t("dsr.updateProgress")}
      subtitle={request.requesterRef}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("dsr.saveWorkflow")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={errorKey ? t(errorKey) : undefined}
      formRef={formRef}
    >
      {savedChanges.length > 0 && (
        <SavedChangesNotice changes={savedChanges} lastChange={request.updatedBy ? { by: request.updatedBy, at: request.updatedAt } : undefined} />
      )}
      <FormSection title={t("dsr.workflowTitle")}>
        {WORKFLOW_STEP_DEFS.map((step) => (
          <CheckboxInput
            key={step.key}
            label={t(step.titleKey)}
            description={t(step.guidanceKey)}
            value={steps[step.key]}
            onChange={(checked) => {
              setSteps((current) => ({ ...current, [step.key]: checked }));
              setErrorKey("");
            }}
            isDisabled={busy}
          />
        ))}
      </FormSection>

      <FormSection title={t("dsr.sectionSafeguards")}>
      <CheckboxInput
        label={t("dsr.thirdPartyRedacted")}
        description={t("dsr.redactHint")}
        value={thirdPartyRedacted}
        onChange={(checked) => { setThirdPartyRedacted(checked); setErrorKey(""); }}
        isDisabled={busy}
      />

      {request.art19Applicable && (
        <>
          <Selector
            label={t("dsr.article19Notice")}
            value={art19Status}
            options={DSR_ART19_STATUSES.map((value) => ({
              value,
              label: ART19_STATUS_LABELS[value],
            }))}
            onChange={(value) => {
              if (value) {
                setArt19Status(value as DsrArt19Status);
                setErrorKey("");
              }
            }}
            isDisabled={busy}
          />
          {art19Status === "sent" && (
            <DateField
              label={t("dsr.recipientsNotified")}
              isOptional
              presentation="native"
              value={asIsoDate(art19NotifiedOn)}
              onChange={(value) => { setArt19NotifiedOn(value ?? ""); setErrorKey(""); }}
              status={submitted && art19DateError ? { type: "error", message: art19DateError } : undefined}
              isDisabled={busy}
            />
          )}
          <TextArea
            label={t("dsr.recipientNote")}
            isOptional
            labelTooltip={t("dsr.recipientHint")}
            value={art19RecipientsNote}
            onChange={(value) => { setArt19RecipientsNote(value); setErrorKey(""); }}
            rows={2}
            maxLength={DSR_TEXT_MAX}
            isDisabled={busy}
          />
        </>
      )}
      </FormSection>

      {systems.length > 0 && (
          <FormSection title={t("dsr.systemExecution")}>
            <ContentStack>
              {systems.map((system) => (
                <TightStack key={system.scopeEntryId}>
                  <Selector
                    label={system.name}
                    description={system.hasTask
                      ? t("dsr.autoStatus")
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
                    label={t("dsr.executionNote", { name: system.name })}
                    isOptional
                    value={system.note}
                    onChange={(value) => updateSystem(system.scopeEntryId, { note: value })}
                    isDisabled={busy}
                  />
                </TightStack>
              ))}
            </ContentStack>
          </FormSection>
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
 * 5-step GDPR DSR workflow checklist (each step's guidance behind its (i)), Art. 19 recipient notification check,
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
  const { t } = useTranslation("privacy");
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
      ? t("dsr.resumeBeforeAccept")
      : !isIdentityVerifiedForAcceptance(request.identityVerificationStatus)
        ? t("dsr.verifyBeforeAccept")
        : request.affectedSystems.length === 0
          ? t("dsr.linkBeforeAccept")
          : null
    : null;

  const actions = canManage && !closed ? (
    <Button label={t("dsr.updateWorkflow")} variant="secondary" onClick={() => setEditing(true)} />
  ) : undefined;

  return (
    <Region
      title={t("dsr.workflowAndSystems")}
      headingId={DSR_SECTION_IDS.workflow}
      isFocusTarget
      meta={t("dsr.stepsDone", { completed: formatInlineCount(completedSteps), total: formatInlineCount(WORKFLOW_STEP_DEFS.length) })}
      actions={actions}
    >
      <ContentStack>
        <Rows aria-label={t("dsr.workflowSteps")}>
          {WORKFLOW_STEP_DEFS.map((step) => {
            const done = request.steps[step.key];
            return (
              <ListItem
                key={step.key}
                label={<Text>{t(step.titleKey)}<DescriptionTip inline title={t(step.titleKey)} description={t(step.guidanceKey)} /></Text>}
                endContent={
                  <StatusMark
                    form={done ? "done" : "plain"}
                    label={done ? t("dsr.done") : t("dsr.pending")}
                  />
                }
              />
            );
          })}
        </Rows>

        <TightStack>
          <Heading level={3}>{t("dsr.noticeAndSafeguards")}</Heading>
          <Facts placement="page">
            <MetadataListItem label={t("dsr.notice")}>
              <DsrArt19Text status={request.art19NoticeStatus} />
            </MetadataListItem>
            {request.art19Applicable && request.art19NotifiedOn && (
              <MetadataListItem label={t("dsr.notified")}>
                <DateText value={request.art19NotifiedOn} />
              </MetadataListItem>
            )}
            <MetadataListItem label={t("dsr.thirdPartyRedaction")}>
              <StatusMark
                form={request.thirdPartyRightsRedacted ? "on" : "plain"}
                label={request.thirdPartyRightsRedacted ? t("dsr.confirmed") : t("dsr.unconfirmed")}
              />
            </MetadataListItem>
          </Facts>
          {request.art19Applicable && request.art19RecipientsNote && (
            <WrittenText>{request.art19RecipientsNote}</WrittenText>
          )}
        </TightStack>

        <TightStack>
          <Heading level={3}>{t("dsr.systems")}</Heading>
          {request.acceptedAt && (
            <InlineFacts>
              <InlineFact><Trans ns="privacy" i18nKey="dsr.acceptanceDate" components={{ date: <DateText value={request.acceptedAt} /> }} /></InlineFact>
              {request.acceptedBy && (
                <InlineFact><Person person={request.acceptedBy} inline size="supporting" /></InlineFact>
              )}
              {linkedTaskCount > 0 && (
                <InlineFact>
                  {openTasks === 0
                    ? t("dsr.allTasksClosed", { count: linkedTaskCount, value: formatInlineCount(linkedTaskCount) })
                    : t("dsr.tasksClosed", { count: linkedTaskCount, value: formatInlineCount(linkedTaskCount), closed: formatInlineCount(closedTasks) })}
                </InlineFact>
              )}
            </InlineFacts>
          )}
          {acceptanceHint && <Text color="secondary">{acceptanceHint}</Text>}
          {request.affectedSystems.length === 0 ? (
            <EmptyState variant="first-use"
              action={!closed && canManage && onEditRequest
                ? <Button label={t("dsr.linkSystems")} variant="secondary" onClick={onEditRequest} />
                : undefined}>
              {!closed && canManage ? t("dsr.noneLinked") : t("dsr.noSystems")}
            </EmptyState>
          ) : (
            <Rows aria-label={t("dsr.systems")}>
              {request.affectedSystems.map((system) => {
                const task = system.remediationTask ?? null;
                if (!task) {
                  return (
                    <ListItem
                      key={system.scopeEntryId}
                      label={(
                        <InlineRow>
                          <Text wordBreak="break-word">{system.name}</Text>
                          <DsrSystemExecutionText status={system.executionStatus} />
                        </InlineRow>
                      )}
                      description={(
                        <ItemLines>
                          <InlineFacts>
                            <InlineFact>{scopeKindLabel(system.kind)}</InlineFact>
                            {system.completedOn && (
                              <InlineFact><Trans ns="privacy" i18nKey="dsr.completionDate" components={{ date: <DateText value={system.completedOn} /> }} /></InlineFact>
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
                  <ListRow
                    key={system.scopeEntryId}
                    title={system.name}
                    status={(
                      <LifecycleText
                        kind="dsr_task"
                        state={task.status === "verified" && task.closureNote ? "closed" : task.status}
                      />
                    )}
                    onActivate={canOpenTask ? () => onOpenTask(task.id) : undefined}
                    activateHint={canOpenTask ? (task.status === "fixed" ? t("dsr.reviewFix") : t("dsr.openTask")) : undefined}
                    menu={canOpenTask && canManageOpenTask ? (
                      <MoreMenu
                        label={t("dsr.moreTaskActions", { name: system.name })}
                        alignment="end"
                        items={[
                          {
                            id: "reassign",
                            label: t("dsr.changeAssignee"),
                            onClick: () => onReassignSystemTask(system),
                          },
                          {
                            id: "close",
                            label: t("dsr.closeWithNote"),
                            onClick: () => onCloseSystemTask(system),
                          },
                        ]}
                      />
                    ) : undefined}
                    body={(
                      <TightStack>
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
                                prefix={task.status === "verified" || !task.overdue ? t("dsr.due") : undefined}
                              />
                            </InlineFact>
                          )}
                          {system.completedOn && (
                            <InlineFact><Trans ns="privacy" i18nKey="dsr.completionDate" components={{ date: <DateText value={system.completedOn} /> }} /></InlineFact>
                          )}
                        </InlineFacts>
                        {system.note && <WrittenText>{system.note}</WrittenText>}
                        {task.closureNote && !closureNoteMatches && <WrittenText>{task.closureNote}</WrittenText>}
                      </TightStack>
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
