import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useCallback, useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listAssignmentMembers } from "../assignment-members/transport";
import { isAuthError, type ApiError } from "../shared/apiError";
import { isValidText } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { TEXT_MAX } from "../shared/limits";
import type { PersonRecord } from "../ui/Person";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { Facts, PageFailure, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { severities, type DueDateDefaults, type RemediationTask, type Severity } from "./transport";
import type { Assignment, WriteFailure } from "./useConnectorRemediation";

const FAILURE_TEXT: Record<WriteFailure, string> = {
  conflict: "The task changed since you opened it. Close and open it again.",
  due_date_fixed: "The due date was fixed when the task was recorded and cannot change.",
  severity_fixed: "The severity was fixed when the task was recorded and cannot change.",
  invalid_due_date: "Choose today or a later date.",
  due_reason_required: "Give a reason for a due date other than the default.",
  invalid_owner: "Choose an operator who is still in this workspace.",
  failed: "The task could not be saved. Try again.",
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

/** What the drawer needs of a recorded task: who owns it now and what was fixed when it was recorded. */
export type AssignableTask = Pick<RemediationTask, "owner" | "unowned" | "severity" | "dueOn">;

/** The drawer's title for a new task, its subtitle and where the default due date counts from. */
export type AssignCopy = {
  openTitle: string;
  subtitle: string;
  severityDescription: string;
  dueDescription?: string;
  itemNoun?: string;
};

const CHECK_COPY: AssignCopy = {
  openTitle: "Assign owner",
  subtitle: "The owner fixes the failed check by the due date.",
  severityDescription: "Sets the default due date, counted from the failed run.",
};

type Defaults = { phase: "loading" } | { phase: "error" } | { phase: "ready"; value: DueDateDefaults };

/**
 * Who may own a remediation task: a member who may contribute to the work assigned to them. The server refuses
 * anyone else with `invalid_remediation_owner`, so the picker offers only them.
 */
const OWNER_CAPABILITY = { capability: "contribution", reach: "assigned_work" } as const;

/**
 * Whether the person a record names may still own its task, read from the same member list the picker offers.
 * `undefined` while it is being read; a failed read counts as not eligible, so the owner is left to choose.
 */
function useEligibleSuggestion(
  access: WorkspaceAccess,
  suggestedId: string | null,
  onAccessChange: (error?: ApiError) => void,
): boolean | undefined {
  const [checked, setChecked] = useState<{ id: string; eligible: boolean } | null>(null);
  useEffect(() => {
    if (!suggestedId) return;
    const controller = new AbortController();
    listAssignmentMembers({
      workspaceId: access.workspaceId, memberId: access.memberId, role: "operator", prefix: suggestedId,
      ...OWNER_CAPABILITY,
    }, withRequestTimeout(controller.signal))
      .then((page) => {
        if (!controller.signal.aborted) setChecked({ id: suggestedId, eligible: page.memberIds.includes(suggestedId) });
      })
      .catch((failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) onAccessChange(failure);
        setChecked({ id: suggestedId, eligible: false });
      });
    return () => controller.abort();
  }, [access.workspaceId, access.memberId, suggestedId, onAccessChange]);
  if (!suggestedId) return false;
  return checked?.id === suggestedId ? checked.eligible : undefined;
}

/**
 * Owner, severity and due date of a remediation task. The due date starts at the severity's
 * default, which the server computes; another date needs a reason. Severity and due date are
 * chosen once, when the task is recorded. A new task starts with the owner its record already
 * names (`suggestedOwner`) while that member is active; a recorded task's owner can only be
 * changed to someone else.
 */
export default function AssignTaskDrawer({
  isOpen, access, task, suggestedOwner = null, onClose, onAssign, loadDueDates, onAccessChange, copy = CHECK_COPY,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  task: AssignableTask | null;
  /** The person the record already names to own its fix, filled in for a new task. */
  suggestedOwner?: PersonRecord | null;
  onClose: () => void;
  onAssign: (choice: Assignment) => Promise<WriteFailure | null>;
  loadDueDates: (signal: AbortSignal) => Promise<DueDateDefaults | null>;
  onAccessChange: (error?: ApiError) => void;
  /** What the drawer says about the record the task is opened from. */
  copy?: AssignCopy;
}) {
  const [owner, setOwner] = useState("");
  const [severity, setSeverity] = useState<Severity>();
  const [due, setDue] = useState<DateInputProps["value"]>();
  const [reason, setReason] = useState("");
  const [defaults, setDefaults] = useState<Defaults>({ phase: "loading" });
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<WriteFailure | null>(null);
  const [reasonProblem, setReasonProblem] = useState("");
  const [recorded, setRecorded] = useState(false);
  const existingTask = task !== null;
  const fixedDue = task?.dueOn ?? undefined;
  const suggested = suggestedOwner && suggestedOwner.active !== false ? suggestedOwner : null;
  // A new task starts with the suggested owner only once the member list confirms they may still own it.
  const suggestionEligible = useEligibleSuggestion(access, isOpen && !task ? suggested?.id ?? null : null, onAccessChange);
  const taskOwner = task?.owner && !task.unowned ? task.owner.id : "";
  const initialOwner = task ? taskOwner : suggestionEligible && suggested ? suggested.id : "";

  const readDefaults = useCallback((signal: AbortSignal) => {
    setDefaults({ phase: "loading" });
    void loadDueDates(signal).then((value) => {
      if (!signal.aborted) setDefaults(value ? { phase: "ready", value } : { phase: "error" });
    });
  }, [loadDueDates]);

  useEffect(() => {
    if (!isOpen) return;
    setOwner(taskOwner);
    setSeverity(task?.severity ?? undefined);
    setDue(undefined);
    setReason("");
    setReasonProblem("");
    setFailure(null);
    if (task) return;
    const controller = new AbortController();
    readDefaults(controller.signal);
    return () => controller.abort();
  }, [isOpen, task, fixedDue, taskOwner, readDefaults]);

  // The confirmed suggestion fills an owner nobody has chosen yet.
  const confirmedSuggestion = !task && suggestionEligible && suggested ? suggested.id : "";
  useEffect(() => {
    if (isOpen && confirmedSuggestion) setOwner((current) => current || confirmedSuggestion);
  }, [isOpen, confirmedSuggestion]);

  // The title names what the drawer was opened for, so it does not change while the drawer closes.
  useEffect(() => {
    if (isOpen) setRecorded(task !== null);
  }, [isOpen]);

  const ready = defaults.phase === "ready" ? defaults.value : null;
  const defaultDue = ready?.defaults.find((item) => item.severity === severity)?.dueOn;
  const defaultPassed = !!ready && !!defaultDue && defaultDue < ready.today;
  const differs = !existingTask && !!due && due !== defaultDue;

  function chooseSeverity(next: Severity) {
    setSeverity(next);
    const nextDefault = ready?.defaults.find((item) => item.severity === next)?.dueOn;
    // A default that has passed is shown, never pre-filled: the operator picks today or later.
    setDue(nextDefault && ready && nextDefault >= ready.today ? nextDefault as DateInputProps["value"] : undefined);
    setReason("");
    setReasonProblem("");
  }

  const missing = !owner ? "Choose an owner."
    : existingTask && owner === initialOwner ? "Choose a different owner."
    : !existingTask && !severity ? "Choose a severity."
      : !existingTask && !due ? "Choose a due date."
        : differs && !reason.trim() ? "Give a reason for the different date."
          : "";

  async function submit() {
    if (missing || busy || (!existingTask && !severity)) return;
    // Astryx's `maxLength` counts the characters and lets a longer text through, so the limit is checked here.
    if (differs && !isValidText(reason.trim(), TEXT_MAX)) {
      setReasonProblem(`Use up to ${TEXT_MAX.toLocaleString("en")} characters for the reason.`);
      return;
    }
    setBusy(true);
    setFailure(null);
    const result = await onAssign(existingTask
      ? { ownerMemberId: owner, ...(severity ? { severity } : {}) }
      : { ownerMemberId: owner, severity, dueOn: due, ...(differs && { dueReason: reason.trim() }) });
    setBusy(false);
    if (result) setFailure(result);
    else onClose();
  }

  const itemNoun = copy.itemNoun ?? "task";
  const fixedNote = task?.severity && fixedDue
    ? `Severity and due date were fixed when the ${itemNoun} was recorded.`
    : task?.severity
      ? `Severity was fixed when the ${itemNoun} was recorded.`
      : `Due date was fixed when the ${itemNoun} was recorded.`;
  const dueDescription = copy.dueDescription ?? "UTC, today or later. Fixed once the task is recorded.";
  const isDirty = owner !== initialOwner || severity !== (task?.severity ?? undefined)
    || due !== undefined || reason !== "";
  const title = recorded ? "Change owner" : copy.openTitle;
  return (
    <FormDrawer isOpen={isOpen} title={title} subtitle={copy.subtitle} onClose={onClose} onSubmit={() => void submit()}
      submitLabel={title} isSubmitting={busy} isDirty={isDirty} disabledReason={missing || undefined}
      error={failure ? FAILURE_TEXT[failure] : undefined}>
      <PersonPicker access={access} role="operator" {...OWNER_CAPABILITY} label="Owner" value={owner}
        onChange={setOwner} onAuthFailure={onAccessChange} isRequired isDisabled={busy}
        knownPeople={task?.owner ? [task.owner] : suggested ? [suggested] : undefined} />
      {existingTask ? (
        (task?.severity || fixedDue) && (
          <TightStack>
            <Facts placement="stack">
              {task?.severity && (
                <MetadataListItem label="Severity">
                  <Text>{SEVERITY_LABEL[task.severity]}</Text>
                </MetadataListItem>
              )}
              {fixedDue && (
                <MetadataListItem label="Due date">
                  <Text><DateText value={fixedDue} /></Text>
                </MetadataListItem>
              )}
            </Facts>
            <Text type="supporting" color="secondary">{fixedNote}</Text>
          </TightStack>
        )
      ) : (
        <>
          {defaults.phase === "error" && (
            <PageFailure
              kind="load"
              title="Could not load the default due dates."
              onRetry={() => readDefaults(new AbortController().signal)}
            />
          )}
          <RadioList label="Severity" value={severity ?? ""} isRequired isDisabled={busy || !ready}
            description={copy.severityDescription}
            onChange={(value) => { if ((severities as readonly string[]).includes(value)) chooseSeverity(value as Severity); }}>
            {severities.map((item) => {
              const itemDue = ready?.defaults.find((entry) => entry.severity === item)?.dueOn;
              return (
                <RadioListItem key={item} value={item} label={SEVERITY_LABEL[item]}
                  description={itemDue ? <>Due <DateText value={itemDue} /></> : undefined} />
              );
            })}
          </RadioList>
          {defaultPassed && defaultDue && (
            <Text as="p" color="secondary">
              The default due date, <DateText value={defaultDue} />, has passed. Choose today or later and give a reason.
            </Text>
          )}
          <DateField label="Due date" description={dueDescription}
            value={due} onChange={setDue}
            min={(ready?.today ?? new Date().toISOString().slice(0, 10)) as DateInputProps["min"]}
            isDisabled={busy || !severity} />
          {differs && (
            <TextArea label="Reason for a different date" value={reason}
              onChange={(value) => { setReason(value); setReasonProblem(""); }} rows={2}
              maxLength={TEXT_MAX} isRequired isDisabled={busy}
              status={reasonProblem ? { type: "error", message: reasonProblem } : undefined}
              description={defaultDue ? `The default for this severity is ${formatDate(defaultDue)}.` : undefined} />
          )}
        </>
      )}
    </FormDrawer>
  );
}
