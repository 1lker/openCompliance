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

const ROLE_LABELS: Record<AssignableRole, string> = {
  operator: "An operator",
  participant: "A participant",
};

function itemCount(count: number): string {
  return `${count} ${count === 1 ? "item" : "items"}`;
}

function assignSkipReason(item: WorkItem): string {
  return item.kind === "remediation_task" && item.primaryAction === "verify_fix"
    ? "Waiting for fix verification"
    : "Owner cannot be changed in bulk";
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
  const totalSelectedCount = items.length + skippedItems.length;
  const allEvidenceRequests = items.length > 0 && items.every((item) => item.kind === "evidence_request");
  const hasEvidenceRequest = items.some((item) => item.kind === "evidence_request");
  const [role, setRole] = useState<AssignableRole>("operator");
  const pickerRole: AssignableRole = allEvidenceRequests ? role : "operator";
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
    ? `Select an active ${pickerRole}.`
    : allAlreadyOwnedByChosen
      ? items.length > 1
        ? "Select someone other than the member who already owns them all."
        : "Select someone other than the current owner."
      : "";
  const reasonError = hasEvidenceRequest
    ? !trimmedReason || trimmedReason.includes("\0")
      ? items.length > 1
        ? "Enter the reason for reassigning these items."
        : "Enter the reason for reassigning this item."
      : codePointLength(trimmedReason) > TEXT_MAX
        ? `Use up to ${TEXT_MAX.toLocaleString("en")} characters.`
        : ""
    : "";

  const tooMany = items.length > REGISTER_PAGE_SIZE;
  const disabledReason = tooMany
    ? `Select up to ${REGISTER_PAGE_SIZE} items at a time.`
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
    ? `${items.length} of ${totalSelectedCount} selected items allow assigning an owner`
    : items.length === 1
      ? items[0]!.title
      : `${itemCount(items.length)} selected`;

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
      reason: "Already assigned to this owner",
    })),
  ];

  return (
    <FormDialog
      isOpen
      title="Assign owner"
      subtitle={subtitle}
      onClose={onCancel}
      onSubmit={submit}
      submitLabel={`Assign ${itemCount(assignCount)}`}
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
          label="Assign to"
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
            <RadioListItem key={option} value={option} label={ROLE_LABELS[option]} />
          ))}
        </RadioList>
      )}
      <PersonPicker
        key={pickerRole}
        access={access}
        role={pickerRole}
        label="New owner"
        value={ownerMemberId}
        onChange={setOwnerMemberId}
        onReturnedIdsChange={setReturned}
        disabledMemberReason={sharedActiveOwnerId
          ? (memberId) => (
            memberId === sharedActiveOwnerId
              ? (items.length > 1 ? "Already owns all selected items" : "Current owner")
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
          label="Reason"
          value={reason}
          onChange={setReason}
          isDisabled={busy}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
        />
      )}
    </FormDialog>
  );
}
