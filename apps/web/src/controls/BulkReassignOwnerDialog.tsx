import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { sessionScopeKey } from "../data/queryClient";
import { BULK_SELECTION_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { fieldStatus, type FieldProblem } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type { RecordNoun } from "./ownerBatch";
import {
  ControlApiError,
  ControlScopeError,
  reassignControlOwners,
  type BulkControlOwnerOutcome,
} from "./transport";

type OwnerField = "owner";

function failureMessage(failure: unknown, { one, many }: RecordNoun): string {
  if (failure instanceof ControlApiError) {
    if (failure.status === 404) {
      return `The selected owner or one of the ${many} is no longer available. Reload and try again.`;
    }
    if (failure.status === 409 && failure.code === "request_id_reused") {
      return "This request ID was already used for another reassignment. Close and try again.";
    }
    if (failure.status === 409 && failure.code === "revision_limit_reached") {
      return `One of the selected ${many} has reached its revision limit.`;
    }
    if (failure.status === 400) {
      return `Select up to ${BULK_SELECTION_MAX} ${many} and an active owner.`;
    }
  }
  return `Could not reassign ${one} owners. Nothing was changed; try again.`;
}

export type BulkReassignOwnerDialogProps<Outcome> = {
  isOpen: boolean;
  access: WorkspaceAccess;
  selectedIds: readonly string[];
  onClose: () => void;
  onSuccess: (outcome: Outcome) => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
};

/** What differs between the registers that reassign owners in a batch. */
export type OwnerBatchRegister<Outcome> = {
  noun: RecordNoun;
  /** Prefix of the request ID that makes a retried batch replay the first attempt's outcome. */
  requestPrefix: string;
  /** The dialog's explanation of what the batch changes, for this many selected records. */
  describe: (count: number) => string;
  reassign: (access: WorkspaceAccess, ids: readonly string[], ownerMemberId: string, requestId: string, signal: AbortSignal) => Promise<Outcome>;
};

const controlOwnerBatch: OwnerBatchRegister<BulkControlOwnerOutcome> = {
  noun: { one: "control", many: "controls" },
  requestPrefix: "ctrl-owner",
  describe: (count) => count === 1
    ? "Choose a new owner for 1 selected control."
    : `Choose a new owner for ${count} selected controls.`,
  reassign: reassignControlOwners,
};

/**
 * Reassigns the owner of one to 30 selected controls in one atomic batch.
 * Each changed control records a new revision; controls already owned by the chosen member stay unchanged.
 */
export default function BulkReassignOwnerDialog(props: BulkReassignOwnerDialogProps<BulkControlOwnerOutcome>) {
  return <OwnerBatchDialog {...props} register={controlOwnerBatch} />;
}

/** Reassigns the owner of one to 30 selected records of one register in one atomic batch, replaying the outcome on retry. */
export function OwnerBatchDialog<Outcome>({
  isOpen,
  access,
  selectedIds,
  onClose,
  onSuccess,
  onAccessChange,
  returnFocusFallbackRef,
  register,
}: BulkReassignOwnerDialogProps<Outcome> & { register: OwnerBatchRegister<Outcome> }) {
  const { noun } = register;
  const [ownerMemberId, setOwnerMemberId] = useState("");
  const [problem, setProblem] = useState<FieldProblem<OwnerField> | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  const inflight = useRef<AbortController | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const scopeKey = sessionScopeKey(access).join("\0");
  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([selectedIds, ownerMemberId]));

  useEffect(() => {
    if (isOpen) return;
    inflight.current?.abort();
    inflight.current = null;
    pending.current = false;
    setOwnerMemberId("");
    setProblem(null);
    setError("");
    setBusy(false);
    rotateRequestId();
  }, [isOpen, rotateRequestId]);

  useEffect(() => {
    inflight.current?.abort();
    inflight.current = null;
    pending.current = false;
    setOwnerMemberId("");
    setProblem(null);
    setError("");
    setBusy(false);
    rotateRequestId();
  }, [scopeKey, rotateRequestId]);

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
      const result = await register.reassign(
        access,
        selectedIds,
        ownerMemberId,
        getRequestId(register.requestPrefix),
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      rotateRequestId();
      onSuccess(result);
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
      setError(failureMessage(failure, noun));
    } finally {
      if (inflight.current === controller) {
        inflight.current = null;
        pending.current = false;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  const count = selectedIds.length;

  const ownerPicked = isValidMemberId(ownerMemberId);

  return (
    <FormDialog
      isOpen={isOpen}
      title={`Reassign ${noun.one} owner`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={count === 1 ? `Reassign 1 ${noun.one}` : `Reassign ${count} ${noun.many}`}
      isSubmitting={busy}
      isSubmitDisabled={count === 0 || !ownerPicked}
      disabledReason={count > 0 && !ownerPicked ? "Choose a new owner." : undefined}
      error={error || undefined}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <Text color="secondary">{register.describe(count)}</Text>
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
