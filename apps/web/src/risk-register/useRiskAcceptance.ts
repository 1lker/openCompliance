import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import type { FieldProblem } from "../ui/feedback";
import { useActionToast } from "../ui/feedback";
import { reachesSection } from "../workspace-session/capabilities";
import { acceptanceOpen, riskApproverRefusals } from "./acceptance";
import { riskRegisterKeys } from "./queries";
import {
  decideRiskAcceptance, proposeRiskAcceptance, type AcceptanceDecision, type AcceptanceProposal, type Risk,
} from "./transport";
import { riskRequestId } from "./useRiskRegister";

/** Why a member is not an independent approver of a risk acceptance: what the server's refusal names. */
export type NotIndependent = keyof typeof riskApproverRefusals;
/** The acceptance fields a server refusal can name. */
export type AcceptanceField = "rationale" | "reviewOn";

type Write =
  | { kind: "propose"; input: AcceptanceProposal }
  | { kind: "decide"; acceptanceId: string; input: AcceptanceDecision };

/** What the risk register lends a risk's acceptance section: its list, its scope check and the risk's reload. */
export type AcceptanceHost = {
  mutationSignal: () => AbortSignal | undefined;
  rejectScope: (failure: unknown) => boolean;
  remember: (risk: Risk) => void;
  reloadRisk: (reference: Risk, signal: AbortSignal, minimum?: number) => Promise<void>;
};

/** What a conflict says happened, and the revision a reload must reach. */
const conflicts: Record<string, { message: string; next: boolean }> = {
  revision_changed: { message: "The risk was reassessed since this was opened. Reload the risk to see its current revision.", next: true },
  acceptance_already_decided: { message: "Another approver already decided this acceptance. Reload the risk to see the decision.", next: false },
  acceptance_pending: { message: "An acceptance of this risk is already waiting for an approver. Reload the risk to see it.", next: false },
  acceptance_in_force: { message: "This risk already has an acceptance in force until its review date. Reload the risk to see it.", next: false },
  treatment_not_accept: { message: "The risk's current treatment is no longer Accept. Reload the risk to see its current revision.", next: false },
};

/**
 * Proposing and deciding the acceptance of one risk. A proposal is offered to program management for a risk whose
 * treatment is Accept and that has no acceptance waiting or in force; a decision to approvers while one waits.
 */
export function useRiskAcceptance(access: WorkspaceAccess, risk: Risk, host: AcceptanceHost) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const write = useMutation({
    mutationFn: ({ current, write: next, requestId, signal }: { current: Risk; write: Write; requestId: string; signal: AbortSignal }) =>
      next.kind === "propose"
        ? proposeRiskAcceptance(access, current, next.input, requestId, signal)
        : decideRiskAcceptance(access, current, next.acceptanceId, next.input, requestId, signal),
    onSuccess: (saved) => {
      host.remember(saved);
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.revisions(access, saved.id), exact: true });
    },
  });
  const [drawer, setDrawer] = useState<"propose" | "decide">();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [serverProblem, setServerProblem] = useState<FieldProblem<AcceptanceField> | null>(null);
  /** The server's refusal of this member as approver of the decision they submitted, shown at the choice it refuses. */
  const [approverError, setApproverError] = useState("");
  const [refused, setRefused] = useState<{ acceptanceId: string; reason: NotIndependent }>();
  const [conflict, setConflict] = useState<{ message: string; minimum: number }>();
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());
  const { acceptance } = risk;
  const canPropose = reachesSection(access, "proposeRiskAcceptance") && risk.treatment?.strategy === "accept"
    && acceptanceOpen(acceptance);
  const canDecide = reachesSection(access, "decideRiskAcceptance") && acceptance?.state === "pending";
  const open = drawer === "propose" ? canPropose : drawer === "decide" ? canDecide : false;
  // The proposer and the risk owner are known from the record; a change of owner only from the server's refusal.
  const notIndependent: NotIndependent | undefined = !acceptance ? undefined
    : access.memberId === acceptance.proposedByMemberId ? "approver_is_proposer"
    : access.memberId === risk.ownerMemberId ? "approver_is_risk_owner"
    : refused?.acceptanceId === acceptance.id ? refused.reason : undefined;

  // A reload can leave nothing to propose or decide: the drawer then closes over the current record.
  useEffect(() => {
    if (drawer && !open && !pending.current) setDrawer(undefined);
  }, [drawer, open]);

  function reset() {
    setError("");
    setServerProblem(null);
    setApproverError("");
    setConflict(undefined);
  }

  function failed(next: Write, key: string, failure: unknown) {
    const code = failure instanceof ControlApiError ? failure.code : undefined;
    const status = failure instanceof ControlApiError ? failure.status : undefined;
    if (next.kind === "decide" && status === 403 && code && Object.hasOwn(riskApproverRefusals, code)) {
      const reason = code as NotIndependent;
      setRefused({ acceptanceId: next.acceptanceId, reason });
      setApproverError(riskApproverRefusals[reason]);
      return;
    }
    // A marked approval from a member the server finds independent: the risk's owner has changed since.
    if (next.kind === "decide" && next.input.singleOperator && status === 400 && code === "invalid_request"
      && refused?.acceptanceId === next.acceptanceId) {
      setRefused(undefined);
      setError("You are now an independent approver of this acceptance. Save the decision again.");
      return;
    }
    if (host.rejectScope(failure)) return;
    const conflictCode = status === 409 && code ? conflicts[code] : undefined;
    if (code === "request_id_reused") {
      requests.current.delete(key);
      setError("This request conflicts with an earlier submission. Try again.");
    } else if (conflictCode) {
      setConflict({ message: conflictCode.message, minimum: risk.revision + (conflictCode.next ? 1 : 0) });
    } else if (status === 400 && code === "invalid_review_date") {
      setServerProblem({ field: "reviewOn", message: "Choose a review date after today (UTC)." });
    } else if (status === 400 && code === "invalid_reason") {
      setServerProblem({ field: "rationale", message: "Enter a rationale of up to 2,000 characters." });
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
    const key = JSON.stringify([risk.id, risk.revision, next]);
    const requestId = requests.current.get(key) ?? riskRequestId();
    requests.current.set(key, requestId);
    try {
      await write.mutateAsync({ current: risk, write: next, requestId, signal: bounded(signal) });
      if (signal.aborted) return;
      requests.current.delete(key);
      setRefused(undefined);
      setDrawer(undefined);
      toast.done(next.kind === "propose" ? "Acceptance proposed."
        : next.input.decision === "approved" ? "Acceptance approved." : "Acceptance rejected.");
    } catch (failure) {
      if (!signal.aborted) failed(next, key, failure);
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
      await host.reloadRisk(risk, bounded(signal), conflict.minimum);
      if (!signal.aborted) setConflict(undefined);
    } catch (failure) {
      if (!signal.aborted && !host.rejectScope(failure)) setError("Could not load the current risk revision. Try again.");
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  return {
    canPropose, canDecide, drawer: open ? drawer : undefined, busy, error, serverProblem, approverError,
    conflict: conflict?.message ?? "", notIndependent,
    propose: (input: AcceptanceProposal) => void save({ kind: "propose", input }),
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
  };
}
