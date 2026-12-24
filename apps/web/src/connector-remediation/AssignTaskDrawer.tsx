import { Trans, useTranslation } from "react-i18next";
import { connectorText } from "../connectors/connectorText";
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
import { formatNumber } from "../i18n";
import { formatDate } from "../ui/format";
import { Facts, PageFailure, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { severities, type DueDateDefaults, type RemediationTask, type Severity } from "./transport";
import type { Assignment, WriteFailure } from "./useConnectorRemediation";
import { TASK_OWNER } from "../shared/ownerEligibility";
import { useMissingInput } from "../ui/forms/useMissingInput";

const FAILURE_TEXT: Record<WriteFailure, string> = {
  get conflict() { return connectorText("connectors.theTaskChangedSinceYouOpenedIt"); },
  get due_date_fixed() { return connectorText("connectors.theDueDateWasFixedWhenThe"); },
  get severity_fixed() { return connectorText("connectors.theSeverityWasFixedWhenTheTask"); },
  get invalid_due_date() { return connectorText("connectors.chooseTodayOrALaterDate"); },
  get due_reason_required() { return connectorText("connectors.giveAReasonForADueDate"); },
  get invalid_owner() { return connectorText("connectors.chooseAnOperatorWhoIsStillIn"); },
  get failed() { return connectorText("connectors.theTaskCouldNotBeSavedTry"); },
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  get critical() { return connectorText("connectors.critical"); },
  get high() { return connectorText("connectors.high"); },
  get medium() { return connectorText("connectors.medium"); },
  get low() { return connectorText("connectors.low"); },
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
  get openTitle() { return connectorText("connectors.assignOwner"); },
  get subtitle() { return connectorText("connectors.theOwnerFixesTheFailedCheckBy"); },
  get severityDescription() { return connectorText("connectors.defaultDueDateHint"); },
};

type Defaults = { phase: "loading" } | { phase: "error" } | { phase: "ready"; value: DueDateDefaults };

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
      ...TASK_OWNER,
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
  const { t } = useTranslation("evidence-connectors");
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


  async function submit() {
    if (busy || (!existingTask && !severity)) return;
    // Astryx's `maxLength` counts the characters and lets a longer text through, so the limit is checked here.
    if (differs && !isValidText(reason.trim(), TEXT_MAX)) {
      setReasonProblem(t("connectors.useUpToCharactersForTheReason", { limit: formatNumber(TEXT_MAX) }));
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

  const itemNoun = copy.itemNoun ?? t("connectors.task");
  const fixedNote = task?.severity && fixedDue
    ? t("connectors.fixedBoth", { item: itemNoun })
    : task?.severity
      ? t("connectors.fixedSeverity", { item: itemNoun })
      : t("connectors.fixedDueDate", { item: itemNoun });
  const dueDescription = copy.dueDescription ?? t("connectors.utcTodayOrLaterFixedOnceThe");
  const isDirty = owner !== initialOwner || severity !== (task?.severity ?? undefined)
    || due !== undefined || reason !== "";
  const title = recorded ? t("connectors.changeOwner") : copy.openTitle;
  const { showMissing, missingStatus } = useMissingInput(!owner ? ["owner", t("connectors.chooseAnOwner")]
    : existingTask && owner === initialOwner ? ["owner", t("connectors.chooseADifferentOwner")]
      : !existingTask && !severity ? ["severity", t("connectors.chooseASeverity")]
        : !existingTask && !due ? ["due", t("connectors.chooseADueDate")]
          : differs && !reason.trim() ? ["reason", t("connectors.giveAReasonForTheDifferentDate")] : null, isOpen);
  return (
    <FormDrawer isOpen={isOpen} title={title} onClose={onClose} onSubmit={() => void submit()}
      submitLabel={title} isSubmitting={busy} isDirty={isDirty} onMissing={showMissing} disabledReason={!existingTask && defaults.phase === "error" ? t("connectors.couldNotLoadTheDefaultDueDates") : undefined}
      isSubmitDisabled={!existingTask && defaults.phase === "loading"}
      error={failure ? FAILURE_TEXT[failure] : undefined}>
      <Text color="secondary">{copy.subtitle}</Text>
      <PersonPicker access={access} role="operator" {...TASK_OWNER} label={t("connectors.owner")} status={missingStatus("owner")} value={owner}
        onChange={setOwner} onAuthFailure={onAccessChange} isRequired isDisabled={busy}
        knownPeople={task?.owner ? [task.owner] : suggested ? [suggested] : undefined} />
      {existingTask ? (
        (task?.severity || fixedDue) && (
          <TightStack>
            <Facts placement="stack">
              {task?.severity && (
                <MetadataListItem label={t("connectors.severityLabel")}>
                  <Text>{SEVERITY_LABEL[task.severity]}</Text>
                </MetadataListItem>
              )}
              {fixedDue && (
                <MetadataListItem label={t("connectors.dueDate")}>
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
              title={t("connectors.couldNotLoadTheDefaultDueDates")}
              onRetry={() => readDefaults(new AbortController().signal)}
            />
          )}
          <RadioList label={t("connectors.severityLabel")} status={missingStatus("severity")} value={severity ?? ""} isRequired isDisabled={busy || !ready}
            labelTooltip={copy.severityDescription}
            onChange={(value) => { if ((severities as readonly string[]).includes(value)) chooseSeverity(value as Severity); }}>
            {severities.map((item) => {
              const itemDue = ready?.defaults.find((entry) => entry.severity === item)?.dueOn;
              return (
                <RadioListItem key={item} value={item} label={SEVERITY_LABEL[item]}
                  description={itemDue ? <>{t("connectors.due")} <DateText value={itemDue} /></> : undefined} />
              );
            })}
          </RadioList>
          {defaultPassed && defaultDue && (
            <Text as="p" color="secondary">
              <Trans ns="evidence-connectors" i18nKey="connectors.defaultExpired" components={{ date: <DateText value={defaultDue} /> }} />
            </Text>
          )}
          <DateField label={t("connectors.dueDate")} status={missingStatus("due")} labelTooltip={dueDescription}
            value={due} onChange={setDue}
            min={(ready?.today ?? new Date().toISOString().slice(0, 10)) as DateInputProps["min"]}
            isDisabled={busy || !severity} />
          {differs && (
            <TextArea label={t("connectors.reasonForADifferentDate")} value={reason}
              onChange={(value) => { setReason(value); setReasonProblem(""); }} rows={2}
              maxLength={TEXT_MAX} isRequired isDisabled={busy}
              status={missingStatus("reason") ?? (reasonProblem ? { type: "error", message: reasonProblem } : undefined)}
              labelTooltip={defaultDue ? t("connectors.theDefaultForThisSeverityIs", { date: formatDate(defaultDue) }) : undefined} />
          )}
        </>
      )}
    </FormDrawer>
  );
}
