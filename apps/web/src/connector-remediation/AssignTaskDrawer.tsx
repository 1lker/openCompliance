import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useCallback, useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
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
export type AssignCopy = { openTitle: string; subtitle: string; severityDescription: string };

const CHECK_COPY: AssignCopy = {
  openTitle: "Assign owner",
  subtitle: "The owner fixes the failed check by the due date.",
  severityDescription: "Sets the default due date, counted from the failed run.",
};

type Defaults = { phase: "loading" } | { phase: "error" } | { phase: "ready"; value: DueDateDefaults };

/**
 * Owner, severity and due date of a remediation task. The due date starts at the severity's
 * default, which the server computes; another date needs a reason. Severity and due date are
 * chosen once, when the task is recorded.
 */
export default function AssignTaskDrawer({
  isOpen, access, task, onClose, onAssign, loadDueDates, onAccessChange, copy = CHECK_COPY,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  task: AssignableTask | null;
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
  const [recorded, setRecorded] = useState(false);
  const fixedDue = task?.dueOn ?? undefined;

  const readDefaults = useCallback((signal: AbortSignal) => {
    setDefaults({ phase: "loading" });
    void loadDueDates(signal).then((value) => {
      if (!signal.aborted) setDefaults(value ? { phase: "ready", value } : { phase: "error" });
    });
  }, [loadDueDates]);

  useEffect(() => {
    if (!isOpen) return;
    setOwner(task?.owner && !task.unowned ? task.owner.id : "");
    setSeverity(task?.severity ?? undefined);
    setDue(undefined);
    setReason("");
    setFailure(null);
    if (task) return;
    const controller = new AbortController();
    readDefaults(controller.signal);
    return () => controller.abort();
  }, [isOpen, task, fixedDue, readDefaults]);

  // The title names what the drawer was opened for, so it does not change while the drawer closes.
  useEffect(() => {
    if (isOpen) setRecorded(task !== null);
  }, [isOpen]);

  const ready = defaults.phase === "ready" ? defaults.value : null;
  const defaultDue = ready?.defaults.find((item) => item.severity === severity)?.dueOn;
  const defaultPassed = !!ready && !!defaultDue && defaultDue < ready.today;
  const differs = !fixedDue && !!due && due !== defaultDue;

  function chooseSeverity(next: Severity) {
    setSeverity(next);
    const nextDefault = ready?.defaults.find((item) => item.severity === next)?.dueOn;
    // A default that has passed is shown, never pre-filled: the operator picks today or later.
    setDue(nextDefault && ready && nextDefault >= ready.today ? nextDefault as DateInputProps["value"] : undefined);
    setReason("");
  }

  const missing = !owner ? "Choose an owner."
    : !severity ? "Choose a severity."
      : !fixedDue && !due ? "Choose a due date."
        : differs && !reason.trim() ? "Give a reason for the different date."
          : "";

  async function submit() {
    if (missing || busy || !severity) return;
    setBusy(true);
    setFailure(null);
    const result = await onAssign(fixedDue
      ? { ownerMemberId: owner, severity }
      : { ownerMemberId: owner, severity, dueOn: due, ...(differs && { dueReason: reason.trim() }) });
    setBusy(false);
    if (result) setFailure(result);
    else onClose();
  }

  const title = recorded ? "Change owner" : copy.openTitle;
  return (
    <Drawer isOpen={isOpen} onOpenChange={(next) => { if (!next) onClose(); }} label={title} purpose="form"
      experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={<DrawerHeader title={title} subtitle={copy.subtitle}
          onOpenChange={(next) => { if (!next) onClose(); }} />}
        content={(
          <LayoutContent>
            <FormLayout defaultOptionality="required">
              {failure && <Banner status="error" role="alert" title={FAILURE_TEXT[failure]} />}
              <AssignmentMemberSelector access={access} role="operator" label="Owner" value={owner}
                onChange={setOwner} onAuthFailure={onAccessChange} isRequired isDisabled={busy} width="100%"
                knownPeople={task?.owner ? [task.owner] : undefined} />
              {fixedDue ? (
                <MetadataList label={{ position: "top" }}>
                  {task?.severity && (
                    <MetadataListItem label="Severity">
                      <Text type="body">{SEVERITY_LABEL[task.severity]} · fixed when the task was recorded</Text>
                    </MetadataListItem>
                  )}
                  <MetadataListItem label="Due date">
                    <Text type="body"><DateText value={fixedDue} /> · fixed when the task was recorded</Text>
                  </MetadataListItem>
                </MetadataList>
              ) : (
                <>
                  {defaults.phase === "error" && (
                    <Banner status="error" role="alert" title="Could not load the default due dates."
                      endContent={<Button label="Retry" variant="secondary"
                        onClick={() => readDefaults(new AbortController().signal)} />} />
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
                    <Text as="p" type="supporting">
                      The default due date, <DateText value={defaultDue} />, has passed. Choose today or later and give a reason.
                    </Text>
                  )}
                  <DateField label="Due date" description="UTC, today or later. Fixed once the task is recorded."
                    value={due} onChange={setDue}
                    min={(ready?.today ?? new Date().toISOString().slice(0, 10)) as DateInputProps["min"]}
                    isDisabled={busy || !severity} />
                  {differs && (
                    <TextArea label="Reason for a different date" value={reason} onChange={setReason} rows={2}
                      isRequired isDisabled={busy}
                      description={defaultDue ? `The default for this severity is ${formatDate(defaultDue)}.` : undefined} />
                  )}
                </>
              )}
            </FormLayout>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} wrap="wrap" vAlign="center">
              <Button label={title} variant="primary" isDisabled={missing !== "" || busy} isLoading={busy}
                onClick={() => void submit()} />
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
              {missing && <Text type="supporting">{missing}</Text>}
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
