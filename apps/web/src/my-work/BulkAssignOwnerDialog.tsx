import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { formatCount } from "../ui/format";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ASSIGNABLE_ROLES, type AssignableRole } from "../controls/evidenceRequestRoles";
import type { ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, TEXT_MAX } from "../shared/limits";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { BulkSkippedList, type BulkSkippedEntry } from "./BulkSkippedList";
import { workItemKey, type WorkItem } from "./transport";
import { CONTROL_OWNER, TASK_OWNER, VENDOR_OWNER, type OwnerEligibility } from "../shared/ownerEligibility";

const TASK_KINDS: ReadonlySet<WorkItem["kind"]> = new Set(["evidence_request", "remediation_task", "corrective_action"]);
const VENDOR_KINDS: ReadonlySet<WorkItem["kind"]> = new Set(["vendor_review", "vendor_certificate", "vendor_agreement_renewal", "vendor_signal_change"]);

function assignSkipReason(item: WorkItem): string {
  return item.kind === "remediation_task" && item.primaryAction === "verify_fix"
    ? translate("myWork.bulk.verifyFix")
    : translate("myWork.bulk.ownerFixed");
}

/** The server rules of the selected kinds, all of them together, so the picker offers nobody the batch would be refused for. */
function ownerFilter(items: readonly WorkItem[]): OwnerEligibility {
  return {
    ...(items.some((item) => VENDOR_KINDS.has(item.kind)) ? VENDOR_OWNER : {}),
    ...(items.some((item) => item.kind === "control_review" || item.kind === "control_owner")
      ? CONTROL_OWNER
      : items.some((item) => TASK_KINDS.has(item.kind)) ? TASK_OWNER : {}),
  };
}

/**
 * Assigns one new owner across up to 30 selected work items in a single step.
 * Offers participants only when every selected item is an evidence request, and requires a reason
 * when any selected item is an evidence request.
 */
export default function BulkAssignOwnerDialog({
  access,
  items,
  skippedItems = [],
  busy,
  error,
  returnFocusFallbackRef,
  onCancel,
  onConfirm,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  items: readonly WorkItem[];
  skippedItems?: readonly WorkItem[];
  busy: boolean;
  error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onCancel: () => void;
  onConfirm: (input: { ownerMemberId: string; reason?: string }) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const totalSelectedCount = items.length + skippedItems.length;
  const allEvidenceRequests = items.length > 0 && items.every((item) => item.kind === "evidence_request");
  const hasEvidenceRequest = items.some((item) => item.kind === "evidence_request");
  const [role, setRole] = useState<AssignableRole>("operator");
  const pickerRole: AssignableRole = allEvidenceRequests ? role : "operator";
  const eligible = pickerRole === "operator" ? ownerFilter(items) : undefined;
  const [ownerMemberId, setOwnerMemberId] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [validationTick, setValidationTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);

  const firstActiveOwnerId = items[0]?.ownerActive === true ? items[0].owner?.id : undefined;
  const sharedActiveOwnerId =
    firstActiveOwnerId && items.every((item) => item.ownerActive === true && item.owner?.id === firstActiveOwnerId)
      ? firstActiveOwnerId
      : undefined;

  const trimmedReason = trimProgramText(reason);
  const allAlreadyOwnedByChosen =
    items.length > 0 && items.every((item) => item.ownerActive === true && item.owner?.id === ownerMemberId);
  const ownerError = !isValidMemberId(ownerMemberId) || !returned.has(ownerMemberId)
    ? t(`myWork.bulk.select.${pickerRole}`)
    : allAlreadyOwnedByChosen
      ? t("myWork.bulk.differentOwner", { count: items.length })
      : "";
  const reasonError = hasEvidenceRequest
    ? !trimmedReason || trimmedReason.includes("\0")
      ? t("myWork.bulk.reassignReason", { count: items.length })
      : codePointLength(trimmedReason) > TEXT_MAX
        ? t("myWork.bulk.limit", { limit: formatCount(TEXT_MAX) })
        : ""
    : "";

  const tooMany = items.length > REGISTER_PAGE_SIZE;
  const disabledReason = tooMany
    ? t("myWork.bulk.maxItems", { limit: formatInlineCount(REGISTER_PAGE_SIZE) })
    : undefined;

  useEffect(() => {
    if (validationTick === 0) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [validationTick]);

  function submit() {
    setSubmitted(true);
    if (busy || tooMany || items.length === 0) return;
    if (ownerError || reasonError) {
      setValidationTick((tick) => tick + 1);
      return;
    }
    onConfirm({
      ownerMemberId,
      ...(hasEvidenceRequest ? { reason: trimmedReason } : {}),
    });
  }

  const subtitle = items.length < totalSelectedCount
    ? t("myWork.bulk.eligibleOwner", { eligible: formatInlineCount(items.length), total: formatInlineCount(totalSelectedCount) })
    : items.length === 1
      ? items[0]!.title
      : t("myWork.bulk.selected", { count: items.length, value: formatInlineCount(items.length) });

  const alreadyOwnedByChosen =
    ownerMemberId && !allAlreadyOwnedByChosen
      ? items.filter((item) => item.ownerActive === true && item.owner?.id === ownerMemberId)
      : [];
  const assignCount = items.length - alreadyOwnedByChosen.length;
  const skippedEntries: BulkSkippedEntry[] = [
    ...skippedItems.map((item) => ({
      key: workItemKey(item),
      title: item.title,
      reason: assignSkipReason(item),
    })),
    ...alreadyOwnedByChosen.map((item) => ({
      key: `unchanged:${workItemKey(item)}`,
      title: item.title,
      reason: t("myWork.bulk.alreadyAssigned"),
    })),
  ];

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("myWork.bulk.assignOwner")}
      subtitle={subtitle}
      onClose={onCancel}
      onSubmit={submit}
      submitLabel={t("myWork.bulk.assign", { count: assignCount, value: formatInlineCount(assignCount) })}
      isSubmitting={busy}
      isSubmitDisabled={items.length === 0 || tooMany}
      disabledReason={disabledReason}
      error={error || undefined}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <BulkSkippedList items={skippedEntries} />
      {allEvidenceRequests && (
        <RadioList
          label={t("myWork.bulk.assignTo")}
          value={role}
          isDisabled={busy}
          orientation="horizontal"
          onChange={(value) => {
            setRole(value as AssignableRole);
            setOwnerMemberId("");
            setReturned(new Set());
          }}
        >
          {ASSIGNABLE_ROLES.map((option) => (
            <RadioListItem key={option} value={option} label={t(`myWork.bulk.role.${option}`)} />
          ))}
        </RadioList>
      )}
      <PersonPicker
        key={pickerRole}
        access={access}
        role={pickerRole}
        {...eligible}
        label={t("myWork.bulk.newOwner")}
        value={ownerMemberId}
        onChange={setOwnerMemberId}
        onReturnedIdsChange={setReturned}
        disabledMemberReason={sharedActiveOwnerId
          ? (memberId) => (
            memberId === sharedActiveOwnerId
              ? t("myWork.bulk.currentOwner", { count: items.length })
              : undefined
          )
          : undefined}
        onAuthFailure={(failure) => onAuthFailure(failure?.status === 404 ? undefined : failure)}
        isRequired
        isDisabled={busy}
        status={submitted && ownerError ? { type: "error", message: ownerError } : undefined}
      />
      {hasEvidenceRequest && (
        <TextArea
          label={t("myWork.reason")}
          value={reason}
          onChange={setReason}
          isDisabled={busy}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
        />
      )}
    </FormDialog>
  );
}
