import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { scopeKinds } from "../program-scope/transport";
import { ActionRegion } from "../ui/ActionRegion";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { formatDate } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { DsrApiError, dsrErrorMessage, updateDataSubjectRequestWorkflow } from "./api";
import { DsrArt19Text, DsrSystemExecutionText } from "./DsrStatus";
import {
  ART19_STATUS_LABELS,
  DSR_ART19_STATUSES,
  DSR_SYSTEM_EXECUTION_STATUSES,
  DSR_TEXT_MAX,
  isDsrClosed,
  SYSTEM_EXECUTION_LABELS,
  todayUtcDate,
} from "./format";
import type {
  DataSubjectRequestDetail,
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
          ...(systems.length > 0 ? {
            systemUpdates: systems.map((system) => ({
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
      if (failure instanceof DsrApiError && (failure.status === 401 || failure.status === 403)) {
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
      <VStack gap={2}>
        <Heading level={3} accessibilityLevel={2}>Five-step DSR workflow</Heading>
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
      </VStack>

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
            width="100%"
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
          <VStack gap={3}>
            <Heading level={3} accessibilityLevel={2}>Affected system execution</Heading>
            {systems.map((system) => (
              <VStack key={system.scopeEntryId} gap={2}>
                <Selector
                  label={system.name}
                  value={system.executionStatus}
                  options={DSR_SYSTEM_EXECUTION_STATUSES.map((value) => ({
                    value,
                    label: SYSTEM_EXECUTION_LABELS[value],
                  }))}
                  onChange={(value) => {
                    if (value) {
                      updateSystem(system.scopeEntryId, {
                        executionStatus: value as DsrSystemExecutionStatus,
                        completedOn: value === "completed"
                          ? (system.completedOn || (todayUtcDate() >= request.receivedOn ? todayUtcDate() : request.receivedOn))
                          : "",
                      });
                    }
                  }}
                  isDisabled={busy}
                  width="100%"
                />
                <TextInput
                  label={`${system.name} execution note`}
                  isOptional
                  value={system.note}
                  onChange={(value) => updateSystem(system.scopeEntryId, { note: value })}
                  isDisabled={busy}
                  width="100%"
                />
              </VStack>
            ))}
          </VStack>
        </>
      )}
    </FormDrawer>
  );
}

export type DsrDetailWorkflowSectionProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  canManage: boolean;
  narrow: boolean;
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
  onSaved,
  onAccessChange,
}: DsrDetailWorkflowSectionProps) {
  const [editing, setEditing] = useState(false);
  const closed = isDsrClosed(request);
  const completedSteps = WORKFLOW_STEP_DEFS.filter((step) => request.steps[step.key]).length;

  const actions = canManage && !closed ? (
    <Button label="Update workflow" variant="secondary" onClick={() => setEditing(true)} />
  ) : undefined;

  return (
    <ActionRegion
      title="Workflow steps and affected systems"
      meta={`${completedSteps} of ${WORKFLOW_STEP_DEFS.length} steps done`}
      actions={actions}
    >
      <VStack gap={4}>
        <List aria-label="DSR workflow steps" hasDividers edge="flush">
          {WORKFLOW_STEP_DEFS.map((step) => {
            const done = request.steps[step.key];
            return (
              <ListItem
                key={step.key}
                label={
                  <StatusMark
                    form={done ? "done" : "plain"}
                    label={step.title}
                    detail={done ? "Done" : "Pending"}
                  />
                }
                description={<Text color="secondary">{step.guidance}</Text>}
              />
            );
          })}
        </List>

        <VStack gap={2}>
          <Heading level={3}>Article 19 recipient notice and safeguards</Heading>
          <MetadataList
            columns="multi"
            orientation="vertical"
            label={{ position: "top" }}
          >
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
          </MetadataList>
          {request.art19Applicable && request.art19RecipientsNote && (
            <WrittenText>{request.art19RecipientsNote}</WrittenText>
          )}
        </VStack>

        <VStack gap={2}>
          <Heading level={3}>Affected systems</Heading>
          {request.affectedSystems.length === 0 ? (
            <Text color="secondary">
              No program scope systems linked yet. Link in-scope systems via Edit request to track execution.
            </Text>
          ) : (
            <List aria-label="Affected systems" hasDividers edge="flush">
              {request.affectedSystems.map((system) => (
                <ListItem
                  key={system.scopeEntryId}
                  label={
                    <HStack gap={2} wrap="wrap" vAlign="center">
                      <Text>{system.name}</Text>
                      <DsrSystemExecutionText status={system.executionStatus} />
                    </HStack>
                  }
                  description={(
                    <VStack gap={1}>
                      <Text type="supporting" color="secondary" className="oc-facts-line">
                        <Fact>{scopeKindLabel(system.kind)}</Fact>
                        {system.completedOn && (
                          <Fact>Completed <DateText value={system.completedOn} /></Fact>
                        )}
                      </Text>
                      {system.note && <WrittenText>{system.note}</WrittenText>}
                    </VStack>
                  )}
                />
              ))}
            </List>
          )}
        </VStack>
      </VStack>

      {editing && (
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
      )}
    </ActionRegion>
  );
}
