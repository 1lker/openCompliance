import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { withRequestTimeout } from "../shared/timeouts";
import { fieldStatus, type FieldProblem } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { reassignPolicyOwners, type BulkPolicyOwnerOutcome } from "./transport";

type OwnerField = "owner";

function failureMessage(failure: unknown): string {
  if (failure instanceof ApiError) {
    if (failure.status === 404) {
      return "The selected owner or one of the policies is no longer available. Reload and try again.";
    }
    if (failure.status === 400) {
      return "Select up to 30 policies and an active owner.";
    }
  }
  return "Could not reassign policy owners. Nothing was changed; try again.";
}

export type BulkReassignPolicyOwnerDialogProps = {
  isOpen: boolean;
  access: WorkspaceAccess;
  selectedIds: readonly string[];
  onClose: () => void;
  onSuccess: (outcome: BulkPolicyOwnerOutcome) => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
};

/**
 * Reassigns the owner of one to 30 selected policies in one atomic batch.
 * Policies already owned by the chosen member or retired stay unchanged.
 */
export default function BulkReassignPolicyOwnerDialog({
  isOpen,
  access,
  selectedIds,
  onClose,
  onSuccess,
  onAccessChange,
  returnFocusFallbackRef,
}: BulkReassignPolicyOwnerDialogProps) {
  const [ownerMemberId, setOwnerMemberId] = useState("");
  const [problem, setProblem] = useState<FieldProblem<OwnerField> | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  const inflight = useRef<AbortController | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const scopeKey = sessionScopeKey(access).join("\0");

  useEffect(() => {
    if (isOpen) return;
    inflight.current?.abort();
    inflight.current = null;
    pending.current = false;
    setOwnerMemberId("");
    setProblem(null);
    setError("");
    setBusy(false);
  }, [isOpen]);

  useEffect(() => {
    inflight.current?.abort();
    inflight.current = null;
    pending.current = false;
    setOwnerMemberId("");
    setProblem(null);
    setError("");
    setBusy(false);
  }, [scopeKey]);

  useEffect(() => () => {
    inflight.current?.abort();
  }, []);

  useEffect(() => {
    if (!problem) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [problem]);

  async function submit() {
    if (pending.current || selectedIds.length === 0) return;
    if (!isValidMemberId(ownerMemberId)) {
      setProblem({ field: "owner", message: "Select an active operator as the new owner." });
      return;
    }
    setProblem(null);
    setError("");
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    pending.current = true;
    setBusy(true);
    try {
      const outcome = await reassignPolicyOwners(
        access,
        selectedIds,
        ownerMemberId,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      onSuccess(outcome);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ControlScopeError) {
        onAccessChange();
        return;
      }
      setError(failureMessage(failure));
    } finally {
      if (inflight.current === controller) {
        inflight.current = null;
        pending.current = false;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  const count = selectedIds.length;
  const description = count === 1
    ? "Choose a new owner for 1 selected policy. If this member already owns it or it is retired, it will be left unchanged."
    : `Choose a new owner for ${count} selected policies. Policies already owned by this member or retired are left unchanged.`;

  return (
    <FormDialog
      isOpen={isOpen}
      title="Reassign policy owner"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={count === 1 ? "Reassign 1 policy" : `Reassign ${count} policies`}
      isSubmitting={busy}
      isSubmitDisabled={count === 0}
      error={error || undefined}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <Text color="secondary">{description}</Text>
      <PersonPicker
        access={access}
        role="operator"
        label="New owner"
        value={ownerMemberId}
        onChange={(value) => {
          setOwnerMemberId(value);
          setProblem(null);
          setError("");
        }}
        onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
        isRequired
        isDisabled={busy}
        status={fieldStatus(problem, "owner")}
      />
    </FormDialog>
  );
}
