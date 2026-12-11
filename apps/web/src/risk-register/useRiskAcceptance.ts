import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
import { ApiError } from "../shared/apiError";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import type { FieldProblem } from "../ui/feedback";
import { useActionToast } from "../ui/feedback";
import { reachesSection } from "../workspace-session/capabilities";
import { acceptanceOpen, type riskApproverRefusals } from "./acceptance";
import { riskRegisterKeys } from "./queries";
import {
  acceptResidualRiskAsOwner, decideRiskAcceptance, NotAcceptanceProposerError, NotRiskOwnerError,
  proposeRiskAcceptance, RiskApproverRefusal, withdrawRiskAcceptance,
  type AcceptanceDecision, type AcceptanceProposal, type Risk,
} from "./transport";

/** Why a member is not an independent approver of a risk acceptance: what the server's refusal names. */
export type NotIndependent = keyof typeof riskApproverRefusals;
/** The acceptance fields a server refusal can name. */
export type AcceptanceField = "rationale" | "reviewOn";

type Write =
  | { kind: "propose"; input: AcceptanceProposal; includeOwnerSignOff: boolean }
  | { kind: "decide"; acceptanceId: string; input: AcceptanceDecision };

/** What the risk register lends a risk's acceptance section: its list, its scope check and the risk's reload. */
export type AcceptanceHost = {
  mutationSignal: () => AbortSignal | undefined;
  withdrawScope: (failure: unknown) => boolean;
  rejectScope: (failure: unknown) => boolean;
  remember: (risk: Risk) => void;
  forget: (riskId: string) => void;
  reloadRisk: (reference: Risk, signal: AbortSignal, minimum?: number) => Promise<void>;
};

/** What a conflict says happened, and the revision a reload must reach. */
const conflicts: Record<string, { message: string; next: boolean }> = {
  revision_changed: { message: "The risk was reassessed since this was opened. Reload the risk to see its current revision.", next: true },
  acceptance_already_decided: { message: "Another approver already decided this acceptance. Reload the risk to see the decision.", next: false },
  acceptance_withdrawn: { message: "This proposal was already withdrawn. Reload the risk to see its current state.", next: false },
  acceptance_lapsed: { message: "This proposal's review date has passed, so it can no longer be decided. Reload the risk to propose a new acceptance.", next: false },
  acceptance_pending: { message: "An acceptance of this risk is already waiting for an approver. Reload the risk to see it.", next: false },
  acceptance_in_force: { message: "This risk already has an acceptance in force until its review date. Reload the risk to see it.", next: false },
  treatment_not_accept: { message: "The risk's current treatment is no longer Accept. Reload the risk to see its current revision.", next: false },
  already_accepted: { message: "The residual risk was already accepted on this revision. Reload the risk to see it.", next: false },
};

/**
 * Proposing and deciding the acceptance of one risk, plus the risk owner's separate residual-risk acceptance
 * (ISO/IEC 27001 6.1.3 f).
 */
export function useRiskAcceptance(access: WorkspaceAccess, risk: Risk, host: AcceptanceHost) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const syncSaved = (saved: Risk) => {
    host.remember(saved);
    void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.revisions(access, saved.id), exact: true });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
  };
  const write = useMutation({
    mutationFn: ({ current, write: next, requestId, signal }: { current: Risk; write: Write; requestId: string; signal: AbortSignal }) =>
      next.kind === "propose"
        ? proposeRiskAcceptance(access, current, next.input, requestId, signal)
        : decideRiskAcceptance(access, current, next.acceptanceId, next.input, requestId, signal),
    onSuccess: syncSaved,
  });
  const ownerWrite = useMutation({
    mutationFn: ({ current, requestId, signal }: { current: Risk; requestId: string; signal: AbortSignal }) =>
      acceptResidualRiskAsOwner(access, current, requestId, signal),
    onSuccess: syncSaved,
  });
  const withdrawWrite = useMutation({
    mutationFn: ({ current, acceptanceId, requestId, signal }: {
      current: Risk; acceptanceId: string; requestId: string; signal: AbortSignal;
    }) => withdrawRiskAcceptance(access, current, acceptanceId, requestId, signal),
    onSuccess: syncSaved,
  });
  const [drawer, setDrawer] = useState<"propose" | "decide">();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [serverProblem, setServerProblem] = useState<FieldProblem<AcceptanceField> | null>(null);
  /** The server's refusal of this member as approver of the decision they submitted, shown at the choice it refuses. */
  const [approverError, setApproverError] = useState("");
  const [refused, setRefused] = useState<{ acceptanceId: string; reason: NotIndependent }>();
  const [conflict, setConflict] = useState<{ message: string; minimum: number }>();

  const [ownerConfirmOpen, setOwnerConfirmOpen] = useState(false);
  const [ownerBusy, setOwnerBusy] = useState(false);
  const [ownerError, setOwnerError] = useState("");
  const [ownerConflict, setOwnerConflict] = useState<{ message: string; minimum: number }>();

  const [withdrawConfirmOpen, setWithdrawConfirmOpen] = useState(false);
  const [withdrawBusy, setWithdrawBusy] = useState(false);
  const [withdrawError, setWithdrawError] = useState("");
  const [withdrawConflict, setWithdrawConflict] = useState<{ message: string; minimum: number }>();

  const pending = useRef(false);
  const ownerPending = useRef(false);
  const withdrawPending = useRef(false);
  const requests = useRef(new Map<string, string>());
  const { acceptance } = risk;
  const ownerAcceptance = risk.ownerAcceptance ?? null;
  const isOwner = access.memberId === risk.ownerMemberId;
  const canAcceptResidual = risk.treatment?.strategy === "accept" && ownerAcceptance === null && isOwner;
  const canPropose = reachesSection(access, "proposeRiskAcceptance") && risk.treatment?.strategy === "accept"
    && acceptanceOpen(acceptance);
  const canDecide = reachesSection(access, "decideRiskAcceptance") && acceptance?.state === "pending";
  const canWithdraw = reachesSection(access, "proposeRiskAcceptance") && acceptance?.state === "pending"
    && access.memberId === acceptance.proposedByMemberId;
  const open = drawer === "propose" ? canPropose : drawer === "decide" ? canDecide : false;
  // The proposer and the risk owner are known from the record; a change of owner only from the server's refusal.
  const notIndependent: NotIndependent | undefined = !acceptance ? undefined
    : access.memberId === acceptance.proposedByMemberId ? "approver_is_proposer"
    : access.memberId === risk.ownerMemberId ? "approver_is_risk_owner"
    : refused?.acceptanceId === acceptance.id ? refused.reason : undefined;

  // A reload can leave nothing to propose, decide, withdraw or accept as owner: the open overlay closes over the current record.
  useEffect(() => {
    if (drawer && !open && !busy) setDrawer(undefined);
  }, [drawer, open, busy]);

  useEffect(() => {
    if (ownerConfirmOpen && !canAcceptResidual && !ownerBusy) {
      setOwnerConfirmOpen(false);
      setOwnerError("");
      setOwnerConflict(undefined);
    }
  }, [ownerConfirmOpen, canAcceptResidual, ownerBusy]);

  useEffect(() => {
    if (withdrawConfirmOpen && !canWithdraw && !withdrawBusy) {
      setWithdrawConfirmOpen(false);
      setWithdrawError("");
      setWithdrawConflict(undefined);
    }
  }, [withdrawConfirmOpen, canWithdraw, withdrawBusy]);

  function reset() {
    setError("");
    setServerProblem(null);
    setApproverError("");
    setConflict(undefined);
  }

  function failed(next: Write, key: string, failure: unknown) {
    const code = failure instanceof ApiError ? failure.code : undefined;
    const status = failure instanceof ApiError ? failure.status : undefined;
    if (failure instanceof NotRiskOwnerError) {
      requests.current.delete(key);
      setConflict({
        message: "Only the risk owner can accept this residual risk. Reload the risk to see the current owner.",
        minimum: risk.revision,
      });
      return;
    }
    if (next.kind === "decide" && failure instanceof RiskApproverRefusal) {
      setRefused({ acceptanceId: next.acceptanceId, reason: failure.code });
      setApproverError(next.input.decision === "approved"
        ? "Ask another approver to decide it, or confirm an approval without an independent approver."
        : "Ask another approver to reject it.");
      return;
    }
    if (host.withdrawScope(failure)) return;
    const conflictCode = status === 409 && code && Object.hasOwn(conflicts, code) ? conflicts[code] : undefined;
    if (code === "request_id_reused") {
      requests.current.delete(key);
      setError("This request conflicts with an earlier submission. Try again.");
    } else if (conflictCode) {
      setConflict({ message: conflictCode.message, minimum: risk.revision + (conflictCode.next ? 1 : 0) });
    } else if (status === 400 && code === "invalid_review_date") {
      setServerProblem({ field: "reviewOn", message: "Choose a review date after today (UTC)." });
    } else if (status === 400 && code === "invalid_reason") {
      setServerProblem({ field: "rationale", message: `Enter a rationale of up to ${TEXT_MAX.toLocaleString("en")} characters.` });
    } else {
      setError(next.kind === "propose" ? "Could not propose the acceptance. Try again." : "Could not save the acceptance decision. Try again.");
    }
  }

  async function save(next: Write) {
    if (!open || conflict) return;
    if (next.kind === "decide" && acceptance?.id !== next.acceptanceId) return;
    const signal = host.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    reset();
    let activeKey = "";
    let recordedOwnerSignOff = false;
    try {
      let targetRisk = risk;
      if (next.kind === "propose" && next.includeOwnerSignOff && canAcceptResidual) {
        const ownerKey = JSON.stringify([risk.id, risk.revision, "owner-accept"]);
        activeKey = ownerKey;
        const ownerRequestId = requests.current.get(ownerKey) ?? createRequestId();
        requests.current.set(ownerKey, ownerRequestId);
        targetRisk = await ownerWrite.mutateAsync({ current: risk, requestId: ownerRequestId, signal: withRequestTimeout(signal) });
        if (signal.aborted) return;
        requests.current.delete(ownerKey);
        recordedOwnerSignOff = true;
      }
      const key = JSON.stringify([targetRisk.id, targetRisk.revision, next.kind === "propose" ? { kind: "propose", input: next.input } : next]);
      activeKey = key;
      const requestId = requests.current.get(key) ?? createRequestId();
      requests.current.set(key, requestId);
      await write.mutateAsync({ current: targetRisk, write: next, requestId, signal: withRequestTimeout(signal) });
      if (signal.aborted) return;
      requests.current.delete(key);
      setRefused(undefined);
      setDrawer(undefined);
      toast.done(next.kind === "propose"
        ? (recordedOwnerSignOff ? "Owner sign-off recorded and acceptance proposed." : "Acceptance proposed.")
        : next.input.decision === "approved" ? "Acceptance approved." : "Acceptance rejected.");
    } catch (failure) {
      if (!signal.aborted) failed(next, activeKey, failure);
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  async function reload() {
    if (!conflict) return;
    const signal = host.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await host.reloadRisk(risk, withRequestTimeout(signal), conflict.minimum);
      if (!signal.aborted) setConflict(undefined);
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) {
        host.forget(risk.id);
        setConflict(undefined);
        setError("");
        setDrawer(undefined);
        return;
      }
      if (!host.rejectScope(failure)) setError("Could not load the current risk revision. Try again.");
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  async function acceptResidual() {
    if (!canAcceptResidual || ownerConflict) return;
    const signal = host.mutationSignal();
    if (!signal || signal.aborted || ownerPending.current) return;
    ownerPending.current = true;
    setOwnerBusy(true);
    setOwnerError("");
    const key = JSON.stringify([risk.id, risk.revision, "owner-accept"]);
    const requestId = requests.current.get(key) ?? createRequestId();
    requests.current.set(key, requestId);
    try {
      await ownerWrite.mutateAsync({ current: risk, requestId, signal: withRequestTimeout(signal) });
      if (signal.aborted) return;
      requests.current.delete(key);
      setOwnerConfirmOpen(false);
      toast.done("Residual risk accepted.");
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof NotRiskOwnerError) {
        requests.current.delete(key);
        setOwnerConflict({
          message: "Only the risk owner can accept this residual risk. Reload the risk to see the current owner.",
          minimum: risk.revision,
        });
      } else if (!host.withdrawScope(failure)) {
        const code = failure instanceof ApiError ? failure.code : undefined;
        const status = failure instanceof ApiError ? failure.status : undefined;
        const conflictCode = status === 409 && code && Object.hasOwn(conflicts, code) ? conflicts[code] : undefined;
        if (code === "request_id_reused") {
          requests.current.delete(key);
          setOwnerError("This request conflicts with an earlier submission. Try again.");
        } else if (conflictCode) {
          setOwnerConflict({ message: conflictCode.message, minimum: risk.revision + (conflictCode.next ? 1 : 0) });
        } else {
          setOwnerError("Could not record residual risk acceptance. Try again.");
        }
      }
    } finally {
      if (!signal.aborted) {
        ownerPending.current = false;
        setOwnerBusy(false);
      }
    }
  }

  async function reloadOwner() {
    if (!ownerConflict) return;
    const signal = host.mutationSignal();
    if (!signal || signal.aborted || ownerPending.current) return;
    ownerPending.current = true;
    setOwnerBusy(true);
    setOwnerError("");
    try {
      await host.reloadRisk(risk, withRequestTimeout(signal), ownerConflict.minimum);
      if (!signal.aborted) setOwnerConflict(undefined);
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) {
        host.forget(risk.id);
        setOwnerConflict(undefined);
        setOwnerError("");
        setOwnerConfirmOpen(false);
        return;
      }
      if (!host.rejectScope(failure)) setOwnerError("Could not load the current risk revision. Try again.");
    } finally {
      if (!signal.aborted) {
        ownerPending.current = false;
        setOwnerBusy(false);
      }
    }
  }

  async function withdraw() {
    if (!canWithdraw || !acceptance || withdrawConflict) return;
    const signal = host.mutationSignal();
    if (!signal || signal.aborted || withdrawPending.current) return;
    withdrawPending.current = true;
    setWithdrawBusy(true);
    setWithdrawError("");
    const key = JSON.stringify([risk.id, risk.revision, "withdraw", acceptance.id]);
    const requestId = requests.current.get(key) ?? createRequestId();
    requests.current.set(key, requestId);
    try {
      await withdrawWrite.mutateAsync({
        current: risk, acceptanceId: acceptance.id, requestId, signal: withRequestTimeout(signal),
      });
      if (signal.aborted) return;
      requests.current.delete(key);
      setWithdrawConfirmOpen(false);
      toast.done("Acceptance proposal withdrawn.");
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof NotAcceptanceProposerError) {
        requests.current.delete(key);
        setWithdrawConflict({
          message: "Only the proposer can withdraw this proposal. Reload the risk to see its current state.",
          minimum: risk.revision,
        });
      } else if (!host.withdrawScope(failure)) {
        const code = failure instanceof ApiError ? failure.code : undefined;
        const status = failure instanceof ApiError ? failure.status : undefined;
        const conflictCode = status === 409 && code && Object.hasOwn(conflicts, code) ? conflicts[code] : undefined;
        if (code === "request_id_reused") {
          requests.current.delete(key);
          setWithdrawError("This request conflicts with an earlier submission. Try again.");
        } else if (conflictCode) {
          setWithdrawConflict({ message: conflictCode.message, minimum: risk.revision + (conflictCode.next ? 1 : 0) });
        } else {
          setWithdrawError("Could not withdraw the acceptance proposal. Try again.");
        }
      }
    } finally {
      if (!signal.aborted) {
        withdrawPending.current = false;
        setWithdrawBusy(false);
      }
    }
  }

  async function reloadWithdraw() {
    if (!withdrawConflict) return;
    const signal = host.mutationSignal();
    if (!signal || signal.aborted || withdrawPending.current) return;
    withdrawPending.current = true;
    setWithdrawBusy(true);
    setWithdrawError("");
    try {
      await host.reloadRisk(risk, withRequestTimeout(signal), withdrawConflict.minimum);
      if (!signal.aborted) setWithdrawConflict(undefined);
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) {
        host.forget(risk.id);
        setWithdrawConflict(undefined);
        setWithdrawError("");
        setWithdrawConfirmOpen(false);
        return;
      }
      if (!host.rejectScope(failure)) setWithdrawError("Could not load the current risk revision. Try again.");
    } finally {
      if (!signal.aborted) {
        withdrawPending.current = false;
        setWithdrawBusy(false);
      }
    }
  }

  return {
    canPropose, canDecide, canWithdraw, isOwner, canAcceptResidual, ownerAcceptance,
    drawer: open ? drawer : undefined, busy, error, serverProblem, approverError,
    conflict: conflict?.message ?? "", notIndependent,
    ownerConfirmOpen, ownerBusy, ownerError, ownerConflict: ownerConflict?.message ?? "",
    withdrawConfirmOpen, withdrawBusy, withdrawError, withdrawConflict: withdrawConflict?.message ?? "",
    propose: (input: AcceptanceProposal, includeOwnerSignOff = false) =>
      void save({ kind: "propose", input, includeOwnerSignOff }),
    decide: (input: AcceptanceDecision) => {
      if (acceptance) void save({ kind: "decide", acceptanceId: acceptance.id, input });
    },
    reload: () => void reload(),
    openDrawer: (kind: "propose" | "decide") => {
      reset();
      setRefused(undefined);
      setDrawer(kind);
    },
    closeDrawer: () => {
      if (pending.current) return;
      reset();
      setRefused(undefined);
      setDrawer(undefined);
    },
    openOwnerConfirm: () => {
      setOwnerError("");
      setOwnerConflict(undefined);
      setOwnerConfirmOpen(true);
    },
    closeOwnerConfirm: () => {
      if (ownerPending.current) return;
      setOwnerError("");
      setOwnerConflict(undefined);
      setOwnerConfirmOpen(false);
    },
    acceptResidual: () => void acceptResidual(),
    reloadOwner: () => void reloadOwner(),
    openWithdrawConfirm: () => {
      setWithdrawError("");
      setWithdrawConflict(undefined);
      setWithdrawConfirmOpen(true);
    },
    closeWithdrawConfirm: () => {
      if (withdrawPending.current) return;
      setWithdrawError("");
      setWithdrawConflict(undefined);
      setWithdrawConfirmOpen(false);
    },
    withdraw: () => void withdraw(),
    reloadWithdraw: () => void reloadWithdraw(),
  };
}
