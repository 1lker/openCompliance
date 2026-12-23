import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { translate } from "../i18n/policiesRisksChecks";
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
  | { kind: "propose"; input: AcceptanceProposal }
  | { kind: "decide"; acceptanceId: string; input: AcceptanceDecision };

/** What the risk register lends a risk's acceptance section: its list, its scope check and the risk's reload. */
export type AcceptanceHost = {
  mutationSignal: () => AbortSignal | undefined;
  withdrawScope: (failure: unknown) => boolean;
  rejectScope: (failure: unknown) => boolean;
  remember: (risk: Risk) => void;
  forget: (riskId: string) => void;
  invalidateLists: () => void;
  reloadRisk: (reference: Risk, signal: AbortSignal, minimum?: number) => Promise<Risk>;
};

/** What a conflict says happened, and the revision a reload must reach. */
const conflicts: Record<string, { message: string; next: boolean }> = {
  revision_changed: { get message() { return translate("risks.reassessedConflict"); }, next: true },
  acceptance_already_decided: { get message() { return translate("risks.decidedConflict"); }, next: false },
  acceptance_withdrawn: { get message() { return translate("risks.withdrawnConflict"); }, next: false },
  acceptance_lapsed: { get message() { return translate("risks.lapsedConflict"); }, next: false },
  acceptance_pending: { get message() { return translate("risks.pendingConflict"); }, next: false },
  acceptance_in_force: { get message() { return translate("risks.inForceConflict"); }, next: false },
  treatment_not_accept: { get message() { return translate("risks.strategyConflict"); }, next: false },
  already_accepted: { get message() { return translate("risks.acceptedConflict"); }, next: false },
  risk_closed: { get message() { return translate("risks.closedConflict"); }, next: false },
};

/**
 * Proposing and deciding the acceptance of one risk, plus the risk owner's separate residual-risk acceptance
 * (ISO/IEC 27001 6.1.3 f).
 */
export function useRiskAcceptance(access: WorkspaceAccess, risk: Risk, host: AcceptanceHost) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const syncSaved = (saved: Risk) => {
    host.remember(saved);
    host.invalidateLists();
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
  /**
   * The risk as it stood when the open form or confirmation was opened, or last reloaded there. The register reads the
   * risk again meanwhile, and a decision must be recorded on the version the person read, never on a later one.
   */
  const [openedRisk, setOpenedRisk] = useState<Risk>();
  const read = openedRisk ?? risk;
  const [drawer, setDrawer] = useState<"propose" | "decide">();
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const error = errorKey && t(errorKey);
  const [serverProblem, setServerProblem] = useState<FieldProblem<AcceptanceField> | null>(null);
  /** The server's refusal of this member as approver of the decision they submitted, shown at the choice it refuses. */
  const [approverErrorKey, setApproverErrorKey] = useState("");
  const approverError = approverErrorKey && t(approverErrorKey);
  const [refused, setRefused] = useState<{ acceptanceId: string; reason: NotIndependent }>();
  const [conflict, setConflict] = useState<{ message: string; minimum: number }>();

  const [ownerConfirmOpen, setOwnerConfirmOpen] = useState(false);
  const [ownerBusy, setOwnerBusy] = useState(false);
  const [ownerErrorKey, setOwnerErrorKey] = useState("");
  const ownerError = ownerErrorKey && t(ownerErrorKey);
  const [ownerConflict, setOwnerConflict] = useState<{ message: string; minimum: number }>();

  const [withdrawConfirmOpen, setWithdrawConfirmOpen] = useState(false);
  const [withdrawBusy, setWithdrawBusy] = useState(false);
  const [withdrawErrorKey, setWithdrawErrorKey] = useState("");
  const withdrawError = withdrawErrorKey && t(withdrawErrorKey);
  const [withdrawConflict, setWithdrawConflict] = useState<{ message: string; minimum: number }>();

  const pending = useRef(false);
  const ownerPending = useRef(false);
  const withdrawPending = useRef(false);
  const requests = useRef(new Map<string, string>());
  const isClosed = Boolean(risk.closure);
  const { acceptance } = risk;
  const ownerAcceptance = risk.ownerAcceptance ?? null;
  const isOwner = access.memberId === risk.ownerMemberId;
  const canAcceptResidual = !isClosed && risk.treatment?.strategy === "accept" && ownerAcceptance === null && isOwner;
  const canPropose = !isClosed && reachesSection(access, "proposeRiskAcceptance") && risk.treatment?.strategy === "accept"
    && acceptanceOpen(acceptance);
  const canDecide = !isClosed && reachesSection(access, "decideRiskAcceptance") && acceptance?.state === "pending";
  const canWithdraw = !isClosed && reachesSection(access, "proposeRiskAcceptance") && acceptance?.state === "pending"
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
      setOwnerErrorKey("");
      setOwnerConflict(undefined);
    }
  }, [ownerConfirmOpen, canAcceptResidual, ownerBusy]);

  useEffect(() => {
    if (withdrawConfirmOpen && !canWithdraw && !withdrawBusy) {
      setWithdrawConfirmOpen(false);
      setWithdrawErrorKey("");
      setWithdrawConflict(undefined);
    }
  }, [withdrawConfirmOpen, canWithdraw, withdrawBusy]);

  function reset() {
    setErrorKey("");
    setServerProblem(null);
    setApproverErrorKey("");
    setConflict(undefined);
  }

  function failed(next: Write, key: string, failure: unknown) {
    const code = failure instanceof ApiError ? failure.code : undefined;
    const status = failure instanceof ApiError ? failure.status : undefined;
    if (failure instanceof NotRiskOwnerError) {
      requests.current.delete(key);
      setConflict({
        message: t("risks.notOwner"),
        minimum: read.revision,
      });
      return;
    }
    if (next.kind === "decide" && failure instanceof RiskApproverRefusal) {
      setRefused({ acceptanceId: next.acceptanceId, reason: failure.code });
      setApproverErrorKey(next.input.decision === "approved"
        ? "risks.confirmWithoutApprover"
        : "risks.requestRejection");
      return;
    }
    if (host.withdrawScope(failure)) return;
    const conflictCode = status === 409 && code && Object.hasOwn(conflicts, code) ? conflicts[code] : undefined;
    if (code === "request_id_reused") {
      requests.current.delete(key);
      setErrorKey("risks.submissionConflict");
    } else if (conflictCode) {
      setConflict({ message: conflictCode.message, minimum: read.revision + (conflictCode.next ? 1 : 0) });
    } else if (status === 400 && code === "invalid_review_date") {
      setServerProblem({ field: "reviewOn", message: t("risks.invalidReviewDate") });
    } else if (status === 400 && code === "invalid_reason") {
      setServerProblem({ field: "rationale", message: t("risks.invalidRationale", { limit: formatNumber(TEXT_MAX) }) });
    } else {
      setErrorKey(next.kind === "propose" ? "risks.proposalFailed" : "risks.decisionFailed");
    }
  }

  async function save(next: Write) {
    if (!open || conflict) return;
    if (next.kind === "decide" && read.acceptance?.id !== next.acceptanceId) return;
    const signal = host.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    reset();
    const key = JSON.stringify([read.id, read.revision, next]);
    const requestId = requests.current.get(key) ?? createRequestId();
    requests.current.set(key, requestId);
    try {
      await write.mutateAsync({ current: read, write: next, requestId, signal: withRequestTimeout(signal) });
      if (signal.aborted) return;
      requests.current.delete(key);
      setRefused(undefined);
      setDrawer(undefined);
      toast.done(next.kind === "propose"
        ? (next.input.includeOwnerSignOff ? t("risks.signedAndProposed") : t("risks.proposed"))
        : next.input.decision === "approved" ? t("risks.approved") : t("risks.rejected"));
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
    setErrorKey("");
    try {
      const latest = await host.reloadRisk(read, withRequestTimeout(signal), conflict.minimum);
      if (!signal.aborted) {
        setOpenedRisk(latest);
        setConflict(undefined);
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) {
        host.forget(read.id);
        setConflict(undefined);
        setErrorKey("");
        setDrawer(undefined);
        return;
      }
      if (!host.rejectScope(failure)) setErrorKey("risks.reloadRiskFailed");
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
    setOwnerErrorKey("");
    const key = JSON.stringify([read.id, read.revision, "owner-accept"]);
    const requestId = requests.current.get(key) ?? createRequestId();
    requests.current.set(key, requestId);
    try {
      await ownerWrite.mutateAsync({ current: read, requestId, signal: withRequestTimeout(signal) });
      if (signal.aborted) return;
      requests.current.delete(key);
      setOwnerConfirmOpen(false);
      toast.done(t("risks.residualAccepted"));
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof NotRiskOwnerError) {
        requests.current.delete(key);
        setOwnerConflict({
          message: t("risks.notOwner"),
          minimum: read.revision,
        });
      } else if (!host.withdrawScope(failure)) {
        const code = failure instanceof ApiError ? failure.code : undefined;
        const status = failure instanceof ApiError ? failure.status : undefined;
        const conflictCode = status === 409 && code && Object.hasOwn(conflicts, code) ? conflicts[code] : undefined;
        if (code === "request_id_reused") {
          requests.current.delete(key);
          setOwnerErrorKey("risks.submissionConflict");
        } else if (conflictCode) {
          setOwnerConflict({ message: conflictCode.message, minimum: read.revision + (conflictCode.next ? 1 : 0) });
        } else {
          setOwnerErrorKey("risks.residualFailed");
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
    setOwnerErrorKey("");
    try {
      const latest = await host.reloadRisk(read, withRequestTimeout(signal), ownerConflict.minimum);
      if (!signal.aborted) {
        setOpenedRisk(latest);
        setOwnerConflict(undefined);
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) {
        host.forget(read.id);
        setOwnerConflict(undefined);
        setOwnerErrorKey("");
        setOwnerConfirmOpen(false);
        return;
      }
      if (!host.rejectScope(failure)) setOwnerErrorKey("risks.reloadRiskFailed");
    } finally {
      if (!signal.aborted) {
        ownerPending.current = false;
        setOwnerBusy(false);
      }
    }
  }

  async function withdraw() {
    if (!canWithdraw || !read.acceptance || withdrawConflict) return;
    const signal = host.mutationSignal();
    if (!signal || signal.aborted || withdrawPending.current) return;
    withdrawPending.current = true;
    setWithdrawBusy(true);
    setWithdrawErrorKey("");
    const key = JSON.stringify([read.id, read.revision, "withdraw", read.acceptance.id]);
    const requestId = requests.current.get(key) ?? createRequestId();
    requests.current.set(key, requestId);
    try {
      await withdrawWrite.mutateAsync({
        current: read, acceptanceId: read.acceptance.id, requestId, signal: withRequestTimeout(signal),
      });
      if (signal.aborted) return;
      requests.current.delete(key);
      setWithdrawConfirmOpen(false);
      toast.done(t("risks.proposalWithdrawn"));
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof NotAcceptanceProposerError) {
        requests.current.delete(key);
        setWithdrawConflict({
          message: t("risks.notProposer"),
          minimum: read.revision,
        });
      } else if (!host.withdrawScope(failure)) {
        const code = failure instanceof ApiError ? failure.code : undefined;
        const status = failure instanceof ApiError ? failure.status : undefined;
        const conflictCode = status === 409 && code && Object.hasOwn(conflicts, code) ? conflicts[code] : undefined;
        if (code === "request_id_reused") {
          requests.current.delete(key);
          setWithdrawErrorKey("risks.submissionConflict");
        } else if (conflictCode) {
          setWithdrawConflict({ message: conflictCode.message, minimum: read.revision + (conflictCode.next ? 1 : 0) });
        } else {
          setWithdrawErrorKey("risks.withdrawalFailed");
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
    setWithdrawErrorKey("");
    try {
      const latest = await host.reloadRisk(read, withRequestTimeout(signal), withdrawConflict.minimum);
      if (!signal.aborted) {
        setOpenedRisk(latest);
        setWithdrawConflict(undefined);
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) {
        host.forget(read.id);
        setWithdrawConflict(undefined);
        setWithdrawErrorKey("");
        setWithdrawConfirmOpen(false);
        return;
      }
      if (!host.rejectScope(failure)) setWithdrawErrorKey("risks.reloadRiskFailed");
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
      void save({
        kind: "propose",
        input: includeOwnerSignOff && canAcceptResidual ? { ...input, includeOwnerSignOff: true } : input,
      }),
    decide: (input: AcceptanceDecision) => {
      if (read.acceptance) void save({ kind: "decide", acceptanceId: read.acceptance.id, input });
    },
    reload: () => void reload(),
    openDrawer: (kind: "propose" | "decide") => {
      reset();
      setRefused(undefined);
      setOpenedRisk(risk);
      setDrawer(kind);
    },
    closeDrawer: () => {
      if (pending.current) return;
      reset();
      setRefused(undefined);
      setDrawer(undefined);
    },
    openOwnerConfirm: () => {
      setOwnerErrorKey("");
      setOwnerConflict(undefined);
      setOpenedRisk(risk);
      setOwnerConfirmOpen(true);
    },
    closeOwnerConfirm: () => {
      if (ownerPending.current) return;
      setOwnerErrorKey("");
      setOwnerConflict(undefined);
      setOwnerConfirmOpen(false);
    },
    acceptResidual: () => void acceptResidual(),
    reloadOwner: () => void reloadOwner(),
    openWithdrawConfirm: () => {
      setWithdrawErrorKey("");
      setWithdrawConflict(undefined);
      setOpenedRisk(risk);
      setWithdrawConfirmOpen(true);
    },
    closeWithdrawConfirm: () => {
      if (withdrawPending.current) return;
      setWithdrawErrorKey("");
      setWithdrawConflict(undefined);
      setWithdrawConfirmOpen(false);
    },
    withdraw: () => void withdraw(),
    reloadWithdraw: () => void reloadWithdraw(),
  };
}
