import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ComponentProps } from "react";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ASSIGNABLE_OPERATOR_CAPABILITY, ASSIGNABLE_OPERATOR_REACH } from "../controls/evidenceRequestRoles";
import { isControlDate } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  adHocRepeats,
  createAdHocTask,
  repeatLabels,
  updateAdHocTask,
  type AdHocRepeat,
  type AdHocTask,
  type AdHocTaskFields,
} from "./adHocTasks";
import { adHocTaskKey, myWorkQueuesListing } from "./queries";

type DateValue = ComponentProps<typeof DateField>["value"];

function textError(value: string, maximum: number, missing?: string): string {
  const trimmed = value.trim();
  if (!trimmed) return missing ?? "";
  if (trimmed.includes("\0")) return "Remove the null character.";
  if (codePointLength(trimmed) > maximum) return `Use ${maximum.toLocaleString("en")} characters or fewer.`;
  return "";
}

/**
 * Writes a free-form task: what to do, who owns it, when it is due and whether it comes back. A new task asks for a
 * due date of today or later; an edit names the version it read, and a task changed in between is read again.
 */
export function AdHocTaskForm({ access, task, today, onClose, onSaved, onAccessError }: {
  access: WorkspaceAccess;
  /** The task to edit; absent for a new one. */
  task?: AdHocTask;
  /** Today in UTC, when known: a new task's due date may not be before it. */
  today: string | null;
  onClose: () => void;
  onSaved: (task: AdHocTask, message: string) => void;
  onAccessError: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const [title, setTitle] = useState(task?.title ?? "");
  const [details, setDetails] = useState(task?.details ?? "");
  const [ownerMemberId, setOwnerMemberId] = useState(task?.owner.id ?? "");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set(task ? [task.owner.id] : []));
  const [dueOn, setDueOn] = useState<DateValue>(task ? toDateValue(task.dueOn) : undefined);
  const [repeat, setRepeat] = useState<AdHocRepeat>(task?.repeat ?? "none");
  const [submitted, setSubmitted] = useState(false);
  const [validationTick, setValidationTick] = useState(0);
  const [error, setError] = useState("");
  const requestId = useRef(createRequestId());
  const formRef = useRef<HTMLFormElement>(null);

  const titleError = textError(title, TITLE_MAX, "Enter what needs to be done.");
  const detailsError = textError(details, TEXT_MAX);
  const ownerError = isValidMemberId(ownerMemberId) && returned.has(ownerMemberId) ? "" : "Select an owner.";
  const dueError = !isControlDate(dueOn)
    ? "Enter a valid UTC due date."
    : !task && today !== null && dueOn < today
      ? "Choose today or a later UTC date."
      : "";
  const isDirty = task
    ? title !== task.title || details !== (task.details ?? "") || ownerMemberId !== task.owner.id
      || dueOn !== task.dueOn || repeat !== task.repeat
    : title !== "" || details !== "" || ownerMemberId !== "" || dueOn !== undefined || repeat !== "none";

  useEffect(() => {
    if (validationTick === 0) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [validationTick]);

  const save = useMutation({
    mutationFn: ({ fields, signal }: { fields: AdHocTaskFields; signal: AbortSignal }) => (task
      ? updateAdHocTask(access, task.id, task.version, fields, signal)
      : createAdHocTask(access, requestId.current, fields, signal)),
    onSuccess: (saved) => {
      queryClient.setQueryData(adHocTaskKey(access, saved.id), saved);
      void queryClient.invalidateQueries(myWorkQueuesListing(access, ["ad_hoc_task"]));
      onSaved(saved, task ? "Task saved" : "Task created");
    },
    onError: (failure: unknown) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      } else if (failure instanceof ApiError && failure.code === "invalid_remediation_owner") {
        setError("This member can no longer own tasks. Select someone else.");
      } else if (failure instanceof ApiError && failure.code === "invalid_due_date") {
        setError("Choose today or a later UTC date.");
      } else if (failure instanceof ApiError && failure.status === 409 && task) {
        void queryClient.invalidateQueries({ queryKey: adHocTaskKey(access, task.id), exact: true });
        setError("Someone changed this task while you were editing. Close and open it again to see the change.");
      } else if (failure instanceof ApiError && failure.status === 404) {
        setError("This task is no longer available.");
      } else {
        setError(task ? "Could not save the task. Try again." : "Could not create the task. Try again.");
      }
    },
  });

  function submit() {
    if (save.isPending) return;
    setSubmitted(true);
    setError("");
    if (titleError || detailsError || ownerError || dueError || !isControlDate(dueOn)) {
      setValidationTick((tick) => tick + 1);
      return;
    }
    save.mutate({
      fields: { title, details, ownerMemberId, dueOn, repeat },
      signal: withRequestTimeout(new AbortController().signal),
    });
  }

  const busy = save.isPending;
  return (
    <FormDrawer
      title={task ? "Edit task" : "New task"}
      subtitle={task?.title}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={task ? "Save" : "Create task"}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      formRef={formRef}
    >
      <FormSection title="Basics">
      <TextInput
        label="Task"
        value={title}
        onChange={(next) => { setTitle(next); requestId.current = createRequestId(); }}
        hasAutoFocus
        isRequired
        isDisabled={busy}
        status={submitted && titleError ? { type: "error", message: titleError } : undefined}
      />
      <TextArea
        label="Details"
        description="What done looks like, and anything the owner needs."
        value={details}
        onChange={(next) => { setDetails(next); requestId.current = createRequestId(); }}
        maxLength={TEXT_MAX}
        rows={3}
        isOptional
        isDisabled={busy}
        status={submitted && detailsError ? { type: "error", message: detailsError } : undefined}
      />
      </FormSection>
      <FormSection title="Ownership and schedule">
      <PersonPicker
        access={access}
        role="operator"
        capability={ASSIGNABLE_OPERATOR_CAPABILITY}
        reach={ASSIGNABLE_OPERATOR_REACH}
        label="Owner"
        value={ownerMemberId}
        onChange={(next) => { setOwnerMemberId(next); requestId.current = createRequestId(); }}
        onReturnedIdsChange={(ids) => setReturned(new Set([...ids, ...(task ? [task.owner.id] : [])]))}
        knownPeople={task ? [task.owner] : undefined}
        onAuthFailure={(failure) => onAccessError(failure?.status === 404 ? undefined : failure)}
        isRequired
        isDisabled={busy}
        status={submitted && ownerError ? { type: "error", message: ownerError } : undefined}
      />
      <FieldPair>
      <DateField
        label="Due date (UTC)"
        value={dueOn}
        onChange={(next) => { setDueOn(next); requestId.current = createRequestId(); }}
        isRequired
        isDisabled={busy}
        status={submitted && dueError ? { type: "error", message: dueError } : undefined}
      />
      <Selector
        label="Repeat"
        description="A repeating task comes back after its owner completes it."
        value={repeat}
        isDisabled={busy}
        onChange={(value) => {
          if (value) {
            setRepeat(value as AdHocRepeat);
            requestId.current = createRequestId();
          }
        }}
        options={adHocRepeats.map((value) => ({ value, label: repeatLabels[value] }))}
      />
      </FieldPair>
      </FormSection>
    </FormDrawer>
  );
}

export default AdHocTaskForm;
