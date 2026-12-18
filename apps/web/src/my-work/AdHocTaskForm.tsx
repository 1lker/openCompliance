import { useTranslation } from "react-i18next";
import { translate } from "../i18n/workspaceAdmin";
import { formatCount } from "../ui/format";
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
  if (trimmed.includes("\0")) return translate("myWork.task.null");
  if (codePointLength(trimmed) > maximum) return translate("myWork.task.limit", { limit: formatCount(maximum) });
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
  const { t } = useTranslation("workspace-admin");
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

  const titleError = textError(title, TITLE_MAX, t("myWork.task.required"));
  const detailsError = textError(details, TEXT_MAX);
  const ownerError = isValidMemberId(ownerMemberId) && returned.has(ownerMemberId) ? "" : t("myWork.task.selectOwner");
  const dueError = !isControlDate(dueOn)
    ? t("myWork.date.invalid")
    : !task && today !== null && dueOn < today
      ? t("myWork.date.tooEarly")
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
      onSaved(saved, task ? t("myWork.task.saved") : t("myWork.task.created"));
    },
    onError: (failure: unknown) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      } else if (failure instanceof ApiError && failure.code === "invalid_remediation_owner") {
        setError("myWork.task.ineligible");
      } else if (failure instanceof ApiError && failure.code === "invalid_due_date") {
        setError("myWork.date.tooEarly");
      } else if (failure instanceof ApiError && failure.status === 409 && task) {
        void queryClient.invalidateQueries({ queryKey: adHocTaskKey(access, task.id), exact: true });
        setError("myWork.task.conflict");
      } else if (failure instanceof ApiError && failure.status === 404) {
        setError("myWork.task.unavailable");
      } else {
        setError(task ? "myWork.task.saveFailed" : "myWork.task.createFailed");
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
      cancelLabel={t("cancel")}
      title={task ? t("myWork.task.editTask") : t("myWork.task.new")}
      subtitle={task?.title}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={task ? t("myWork.task.save") : t("myWork.task.create")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error ? t(error) : undefined}
      formRef={formRef}
    >
      <FormSection title={t("panelSections.basics")}>
      <TextInput
        label={t("myWork.task.title")}
        value={title}
        onChange={(next) => { setTitle(next); requestId.current = createRequestId(); }}
        hasAutoFocus
        isRequired
        isDisabled={busy}
        status={submitted && titleError ? { type: "error", message: titleError } : undefined}
      />
      <TextArea
        label={t("myWork.task.details")}
        labelTooltip={t("myWork.task.detailsHint")}
        value={details}
        onChange={(next) => { setDetails(next); requestId.current = createRequestId(); }}
        maxLength={TEXT_MAX}
        rows={3}
        isOptional
        isDisabled={busy}
        status={submitted && detailsError ? { type: "error", message: detailsError } : undefined}
      />
      </FormSection>
      <FormSection title={t("panelSections.ownershipAndSchedule")}>
      <PersonPicker
        access={access}
        role="operator"
        capability={ASSIGNABLE_OPERATOR_CAPABILITY}
        reach={ASSIGNABLE_OPERATOR_REACH}
        label={t("myWork.owner")}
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
        label={t("myWork.task.dueDate")}
        value={dueOn}
        onChange={(next) => { setDueOn(next); requestId.current = createRequestId(); }}
        isRequired
        isDisabled={busy}
        status={submitted && dueError ? { type: "error", message: dueError } : undefined}
      />
      <Selector
        label={t("myWork.task.repeatLabel")}
        labelTooltip={t("myWork.task.repeatHint")}
        value={repeat}
        isDisabled={busy}
        onChange={(value) => {
          if (value) {
            setRepeat(value as AdHocRepeat);
            requestId.current = createRequestId();
          }
        }}
        options={adHocRepeats.map((value) => ({ value, label: t(`myWork.task.repeat.${value}`) }))}
      />
      </FieldPair>
      </FormSection>
    </FormDrawer>
  );
}

export default AdHocTaskForm;
