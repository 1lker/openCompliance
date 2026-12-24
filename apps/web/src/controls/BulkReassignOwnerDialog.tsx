import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { sessionScopeKey } from "../data/queryClient";
import { notConfirmedMessage, useLostAnswers } from "../data/useLostAnswers";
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
import { CONTROL_OWNER } from "../shared/ownerEligibility";
import { useMissingInput } from "../ui/forms/useMissingInput";

type OwnerField = "owner";

function failureMessage(failure: unknown, unconfirmed: boolean, { one, many }: RecordNoun, limit: number): string {
  if (failure instanceof ControlApiError) {
    if (failure.status === 404) {
      return translate("theSelectedOwnerOrOneOfThe1", { value: many });
    }
    if (failure.status === 409 && failure.code === "request_id_reused") {
      return translate("thisRequestIDWasAlreadyUsedForAnother");
    }
    if (failure.status === 409 && failure.code === "revision_limit_reached") {
      return translate("oneOfTheSelected1HasReachedIts", { value: many });
    }
    if (failure.status === 400) {
      return translate("selectUpTo12AndAnActive", { value: formatCount(limit), second: many });
    }
  }
  if (unconfirmed) return notConfirmedMessage();
  return translate("couldNotReassign1OwnersNothingWasChanged", { value: one });
}

export type BulkReassignOwnerDialogProps<Outcome> = {
  isOpen: boolean;
  access: WorkspaceAccess;
  selectedIds: readonly string[];
  onClose: () => void;
  onSuccess: (outcome: Outcome) => void;
  /** The dialog closes although a change may have been saved: the register reads its records again. */
  onUnconfirmed: () => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
};

/** What differs between the registers that reassign owners in a batch. */
export type OwnerBatchRegister<Outcome> = {
  noun: RecordNoun;
  /** Prefix of the request ID that makes a retried batch replay the first attempt's outcome. */
  requestPrefix: string;
  /** The most records one batch takes, when that is not `BULK_SELECTION_MAX`. */
  limit?: number;
  /** Which operators may own these records, when not every operator may. */
  eligible?: typeof CONTROL_OWNER;
  /** The dialog's explanation of what the batch changes, for this many selected records. */
  describe: (count: number) => string;
  reassign: (access: WorkspaceAccess, ids: readonly string[], ownerMemberId: string, requestId: string, signal: AbortSignal) => Promise<Outcome>;
};

const controlOwnerBatch: OwnerBatchRegister<BulkControlOwnerOutcome> = {
  noun: { get one() { return translate("controlNoun"); }, get many() { return translate("controlsNoun"); } },
  requestPrefix: "ctrl-owner",
  describe: (count) => translate("chooseANewOwnerFor1SelectedControls", { count, value: formatCount(count) }),
  eligible: CONTROL_OWNER,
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
  onUnconfirmed,
  onAccessChange,
  returnFocusFallbackRef,
  register,
}: BulkReassignOwnerDialogProps<Outcome> & { register: OwnerBatchRegister<Outcome> }) {
  const { t } = useTranslation("controls-frameworks");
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
  const { noteFailure, hasLost, forget } = useLostAnswers();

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
    forget();
  }, [isOpen, rotateRequestId, forget]);

  useEffect(() => {
    inflight.current?.abort();
    inflight.current = null;
    pending.current = false;
    setOwnerMemberId("");
    setProblem(null);
    setError("");
    setBusy(false);
    rotateRequestId();
    forget();
  }, [scopeKey, rotateRequestId, forget]);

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
      setProblem({ field: "owner", message: t("selectAnActiveOperatorAsTheNewOwner") });
      return;
    }
    setProblem(null);
    setError("");
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    pending.current = true;
    setBusy(true);
    const requestId = getRequestId(register.requestPrefix);
    try {
      const result = await register.reassign(
        access,
        selectedIds,
        ownerMemberId,
        requestId,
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
      setError(failureMessage(failure, noteFailure(failure, requestId), noun, register.limit ?? BULK_SELECTION_MAX));
    } finally {
      if (inflight.current === controller) {
        inflight.current = null;
        pending.current = false;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  function close() {
    if (hasLost()) onUnconfirmed();
    onClose();
  }

  const count = selectedIds.length;

  const ownerPicked = isValidMemberId(ownerMemberId);

  const { showMissing, missingStatus } = useMissingInput(ownerPicked ? null : ["owner", t("chooseANewOwner")], isOpen);
  return (
    <FormDialog
      isOpen={isOpen}
      title={t("reassign1Owner", { value: noun.one })}
      onClose={close}
      onSubmit={() => void submit()}
      submitLabel={t("reassignSelected", { count, value: count === 1 ? noun.one : formatCount(count), second: noun.many })}
      isSubmitting={busy}
      isSubmitDisabled={count === 0}
      onMissing={showMissing}
      error={error || undefined}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <Text color="secondary">{register.describe(count)}</Text>
      <PersonPicker
        access={access}
        role="operator"
        {...register.eligible}
        label={t("newOwner")}
        value={ownerMemberId}
        onChange={(value) => {
          setOwnerMemberId(value);
          setProblem(null);
          setError("");
        }}
        onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
        isRequired
        isDisabled={busy}
        status={missingStatus("owner") ?? (fieldStatus(problem, "owner"))}
      />
    </FormDialog>
  );
}
