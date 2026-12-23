import { useTranslation } from "react-i18next";
import { translate } from "../i18n/policiesRisksChecks";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { reachesSection } from "../workspace-session/capabilities";
import { beyondMaximumText } from "./ExceptionForm";
import {
  ExceptionScopeError, loadCheckException, saveCheckException,
  type ExceptionDraft, type ExceptionResponse, type ExceptionScope,
} from "./transport";

/** Why a member is not an independent approver of an exception: what the server's refusal names. */
export type NotIndependent = "proposer" | "owner" | "control_owner";
const approverRefusals: Record<string, NotIndependent> = {
  approver_is_proposer: "proposer",
  approver_is_exception_owner: "owner",
  approver_owns_control: "control_owner",
};

const expiryRecheckInterval = 5_000;

export function useCheckException(
  scope: ExceptionScope,
  revalidateSession: (error?: ApiError, signal?: AbortSignal) => Promise<boolean>,
  onCheckUnavailable: () => void,
  historical: boolean,
  initial?: ExceptionResponse,
  /** Hands a save's 401 or 403 to the session, which an open drawer holds with what was typed. */
  onSaveRefused?: (error: ApiError) => void,
) {
  const { t } = useTranslation("policies-risks-checks");
  const [data, setData] = useState(initial);
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "unavailable">(initial ? "ready" : "loading");
  const [formOpen, setFormOpen] = useState(false);
  const [withdrawOpen, setWithdrawOpen] = useState(false);
  const [withdrawing, setWithdrawing] = useState(false);
  const [withdrawErrorKey, setWithdrawErrorKey] = useState("");
  const withdrawError = withdrawErrorKey && t(withdrawErrorKey);
  const [saving, setSaving] = useState(false);
  const [rechecking, setRechecking] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const error = errorKey && t(errorKey);
  /** The server's refusal of this member as approver of the decision they submitted. */
  const [approverError, setApproverError] = useState("");
  /** The server's refusal of the proposal's expiry, shown under the expiry field. */
  const [expiryError, setExpiryError] = useState("");
  const toast = useActionToast();
  const [conflict, setConflict] = useState<"revision" | "proposal">();
  /** The exception the server refused this member as approver of, and why. */
  const [refusedApprover, setRefusedApprover] = useState<{ exceptionId: string; reason: NotIndependent }>();
  const lifetime = useRef<AbortController | null>(null);
  const pending = useRef<AbortController | null>(null);
  const scopeProbe = useRef<AbortSignal | null>(null);
  const requests = useRef(new Map<string, string>());
  const accessActions = useRef({ revalidateSession, onCheckUnavailable, onSaveRefused });
  accessActions.current = { revalidateSession, onCheckUnavailable, onSaveRefused };

  const rejectScope = useCallback(async (failure: unknown, signal: AbortSignal) => {
    if (!(failure instanceof ExceptionScopeError)
      && !(failure instanceof ApiError && [401, 403, 404].includes(failure.status))) return false;
    const scopeSignal = lifetime.current?.signal;
    if (signal.aborted || !scopeSignal || scopeSignal.aborted || scopeProbe.current) return true;
    pending.current?.abort();
    pending.current = null;
    setData(undefined);
    setFormOpen(false);
    setWithdrawOpen(false);
    setWithdrawing(false);
    setSaving(false);
    setStatus("unavailable");
    if ((failure instanceof ApiError && failure.status === 404)
      || (scope.expectedExceptionId && failure instanceof ExceptionScopeError && !failure.recheckSession)) accessActions.current.onCheckUnavailable();
    else if (failure instanceof ApiError || failure.recheckSession) {
      scopeProbe.current = scopeSignal;
      setRechecking(true);
      try {
        await accessActions.current.revalidateSession(failure instanceof ApiError ? failure : undefined, scopeSignal);
      } finally {
        if (scopeProbe.current === scopeSignal) {
          scopeProbe.current = null;
          if (!scopeSignal.aborted) setRechecking(false);
        }
      }
    }
    return true;
  }, [scope.expectedExceptionId]);
  const ownerAccessError = useCallback((failure?: ApiError) => {
    const signal = lifetime.current?.signal;
    if (signal) void rejectScope(failure ?? new ExceptionScopeError(true), signal);
  }, [rejectScope]);

  const beginOperation = useCallback(() => {
    const scopeSignal = lifetime.current?.signal;
    if (!scopeSignal || scopeSignal.aborted || pending.current || scopeProbe.current) return;
    const controller = new AbortController();
    pending.current = controller;
    return { controller, signal: AbortSignal.any([scopeSignal, controller.signal]) };
  }, []);

  const reload = useCallback(async () => {
    const operation = beginOperation();
    if (!operation) return;
    const { controller, signal } = operation;
    setStatus("loading");
    try {
      const result = await loadCheckException(scope, withRequestTimeout(signal));
      if (signal.aborted) return;
      setData(result);
      setStatus("ready");
      setConflict(undefined);
      setErrorKey("");
      // A control owner's refusal holds until the server answers again: ownership may have moved since.
      setRefusedApprover(undefined);
    } catch (failure) {
      if (!signal.aborted && !(await rejectScope(failure, signal))) setStatus("error");
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  }, [scope, beginOperation, rejectScope]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    pending.current = null;
    scopeProbe.current = null;
    if (!initial) void reload();
    return () => controller.abort();
  }, [initial, reload]);

  const proposal = data?.exception;
  const clockOffset = data?.serverClockOffset ?? 0;
  // A covered run needs nothing while the exception that covered it is in force.
  const coveredInForce = !proposal && data?.coveredBy?.state === "approved";
  const watchedExpiry = proposal && (proposal.state === "pending" || proposal.state === "approved") ? proposal.expiresAt
    : coveredInForce ? data?.coveredBy?.expiresAt : undefined;
  useEffect(() => {
    if (!watchedExpiry || status !== "ready" || saving || conflict) return;
    const untilExpiry = Date.parse(watchedExpiry) - (Date.now() + clockOffset);
    const delay = untilExpiry > 0 ? Math.min(untilExpiry, 2147483647) : expiryRecheckInterval;
    const timer = window.setTimeout(() => { void reload(); }, delay);
    return () => window.clearTimeout(timer);
  }, [watchedExpiry, clockOffset, status, saving, conflict, reload]);

  // A decided or expired exception is renewed by a new proposal that names it. A later run of the
  // same rule and target with no exception of its own renews the newest non-withdrawn exception of
  // an earlier run, and waits while the server says one proposed on another run can still be
  // decided. A proposal that was withdrawn or can no longer be decided is not renewed: a new
  // proposal stands in for it (renewing the newest earlier non-withdrawn exception if one exists).
  const newest = (!proposal || proposal.state === "withdrawn")
    ? data?.earlier.find((item) => item.state !== "withdrawn")
    : undefined;
  const pendingElsewhere = (!proposal || proposal.state === "withdrawn")
    ? data?.earlier.find((item) => item.id === data.proposalWaitsFor)
    : undefined;
  const renewalOf = proposal && proposal.state !== "withdrawn" ? proposal : newest;
  const renewable = !!renewalOf && renewalOf.state !== "pending" && renewalOf.state !== "undecidable" && renewalOf.state !== "withdrawn";
  const canPropose = !historical && status === "ready" && data?.eligible
    && (!proposal || proposal.state === "withdrawn" || renewable)
    && !pendingElsewhere && !coveredInForce && scope.followsUp === true && !conflict;
  const canWithdraw = !historical && status === "ready" && data?.eligible && proposal?.state === "pending"
    && proposal.proposedByMemberId === scope.access.memberId && scope.followsUp === true && !conflict;
  const canDecide = !historical && status === "ready" && data?.eligible && proposal?.state === "pending"
    && reachesSection(scope.access, "decideException") && !conflict;
  // The proposer and the exception owner are known from the proposal; a control owner only from the server's refusal.
  const notIndependent: NotIndependent | undefined = !proposal ? undefined
    : scope.access.memberId === proposal.proposedByMemberId ? "proposer"
    : scope.access.memberId === proposal.ownerMemberId ? "owner"
    : refusedApprover?.exceptionId === proposal.id ? refusedApprover.reason : undefined;
  const canLinkRetest = status === "ready" && !!proposal && proposal.state !== "withdrawn"
    && !proposal.verifiedRetest && data?.retestAvailable === true && scope.followsUp === true && !conflict;

  async function save(input: ExceptionDraft) {
    if (!formOpen) return;
    if (input.kind === "proposal" && (!canPropose || (input.proposal.renewsExceptionId ?? undefined) !== (renewable ? renewalOf?.id : undefined))) return;
    if (input.kind === "decision" && (!canDecide || proposal?.id !== input.exceptionId)) return;
    if (input.kind === "retest" && (!canLinkRetest || proposal?.id !== input.exception.id)) return;
    const operation = beginOperation();
    if (!operation) return;
    const { controller, signal } = operation;
    setSaving(true);
    setErrorKey("");
    setApproverError("");
    setExpiryError("");
    const key = input.kind === "retest" ? JSON.stringify(["retest", input.exception.id, input.remediation.id]) : JSON.stringify(input);
    const requestId = requests.current.get(key) ?? createRequestId();
    requests.current.set(key, requestId);
    try {
      const result = await saveCheckException(scope, input, requestId, withRequestTimeout(signal));
      if (signal.aborted) return;
      requests.current.delete(key);
      const preservedEarlier = result.earlier.length > 0
        ? result.earlier
        : (input.kind === "proposal" && input.proposal.renewsExceptionId && data?.exception
          ? [data.exception, ...(data.earlier ?? []).filter((item) => item.id !== data.exception?.id)]
          : (data?.earlier ?? []));
      setData({
        ...result,
        earlier: preservedEarlier,
        earlierNextBefore: result.earlier.length > 0
          ? result.earlierNextBefore
          : (data?.earlierNextBefore ?? null),
        latestExpiresAt: result.latestExpiresAt ?? data?.latestExpiresAt ?? null,
        maximumMonths: result.maximumMonths ?? data?.maximumMonths ?? null,
      });
      setFormOpen(false);
      toast.done(input.kind === "retest" ? t("exceptions.linked")
        : input.kind === "proposal" ? (input.proposal.renewsExceptionId ? t("exceptions.renewalRecorded") : t("exceptions.proposalRecorded"))
        : t("exceptions.decisionRecorded"));
      if (input.kind !== "retest" && !result.eligible) setConflict("revision");
    } catch (failure) {
      if (signal.aborted) return;
      const refusal = input.kind === "decision" && failure instanceof ApiError && failure.status === 403 && failure.code
        ? approverRefusals[failure.code] : undefined;
      if (refusal && input.kind === "decision") {
        setRefusedApprover({ exceptionId: input.exceptionId, reason: refusal });
        setApproverError(notIndependentText(refusal, input.decision, input.compensatingControl));
        return;
      }
      // A marked approval from a member the server finds independent: the control they owned has moved on.
      if (input.kind === "decision" && input.singleOperator && failure instanceof ApiError && failure.status === 400
        && failure.code === "invalid_request" && refusedApprover?.exceptionId === input.exceptionId) {
        setRefusedApprover(undefined);
        setErrorKey("exceptions.independentNow");
        return;
      }
      const saveRefused = accessActions.current.onSaveRefused;
      if (saveRefused && isAuthError(failure)) {
        // The drawer stays with what was typed while it holds the refusal; closing it hands the refusal on.
        refuseUnlessDeferred(saveRefused, failure, () => { void rejectScope(failure, signal); });
        return;
      }
      if (await rejectScope(failure, signal)) return;
      if (failure instanceof ApiError && failure.status === 409) {
        if (failure.code === "request_id_reused") {
          requests.current.delete(key);
          setErrorKey("exceptions.requestConflict");
        } else if (input.kind === "retest" && (failure.code === "remediation_not_verified" || failure.code === "invalid_retest_proof")) {
          setErrorKey("exceptions.linkRefused");
        } else {
          setFormOpen(false);
          setConflict(!historical && (failure.code === "revision_changed" || failure.code === "exception_not_eligible") ? "revision" : "proposal");
        }
      } else if (failure instanceof ApiError && failure.code === "invalid_expiry") {
        setExpiryError(t("exceptions.futureExpiry"));
      } else if (failure instanceof ApiError && failure.code === "expiry_beyond_maximum") {
        setExpiryError(beyondMaximumText(data?.maximumMonths ?? null));
      } else {
        setErrorKey(input.kind === "retest" ? "exceptions.linkFailed" : "exceptions.saveFailed");
      }
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        if (!signal.aborted) setSaving(false);
      }
    }
  }

  async function withdraw() {
    if (!withdrawOpen || !canWithdraw || !proposal) return;
    const operation = beginOperation();
    if (!operation) return;
    const { controller, signal } = operation;
    setWithdrawing(true);
    setWithdrawErrorKey("");
    const key = JSON.stringify(["withdraw", proposal.id]);
    const requestId = requests.current.get(key) ?? createRequestId();
    requests.current.set(key, requestId);
    try {
      const result = await saveCheckException(
        scope,
        { kind: "withdraw", exceptionId: proposal.id, exception: proposal },
        requestId,
        withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      requests.current.delete(key);
      setWithdrawOpen(false);
      toast.done(t("exceptions.withdrawn"));
      let nextData: ExceptionResponse = {
        ...result,
        earlier: result.earlier.length > 0 ? result.earlier : (data?.earlier ?? []),
        earlierNextBefore: result.earlier.length > 0
          ? result.earlierNextBefore
          : (data?.earlierNextBefore ?? null),
        latestExpiresAt: result.latestExpiresAt ?? data?.latestExpiresAt ?? null,
        maximumMonths: result.maximumMonths ?? data?.maximumMonths ?? null,
      };
      try {
        const refreshed = await loadCheckException(scope, withRequestTimeout(signal));
        if (!signal.aborted) nextData = refreshed;
      } catch (refreshFailure) {
        if (!signal.aborted && await rejectScope(refreshFailure, signal)) return;
      }
      if (signal.aborted) return;
      setData(nextData);
      if (!nextData.eligible) setConflict("revision");
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 403 && failure.code === "not_exception_proposer") {
        setWithdrawErrorKey("exceptions.onlyProposer");
        return;
      }
      if (await rejectScope(failure, signal)) return;
      if (failure instanceof ApiError && failure.status === 409) {
        if (failure.code === "request_id_reused") {
          requests.current.delete(key);
          setWithdrawErrorKey("exceptions.requestConflict");
        } else {
          setWithdrawOpen(false);
          setConflict(!historical && (failure.code === "revision_changed" || failure.code === "exception_not_eligible")
            ? "revision"
            : "proposal");
        }
      } else {
        setWithdrawErrorKey("exceptions.withdrawFailed");
      }
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        if (!signal.aborted) setWithdrawing(false);
      }
    }
  }

  return {
    data, status, formOpen, saving, rechecking, error, approverError, expiryError, conflict,
    canPropose, canWithdraw, canDecide, canLinkRetest,
    withdrawOpen, withdrawing, withdrawError,
    reload, save, withdraw,
    notIndependent,
    pendingElsewhere,
    renewsExceptionId: renewable ? renewalOf?.id : undefined,
    /** For a renewal, the resources the renewed exception accepted; null when it accepted the whole test. */
    renewsAccepted: renewable ? renewalOf?.acceptedResources ?? null : undefined,
    /** The newest earlier exception when it can no longer be decided: a new proposal stands in for it. */
    replacedByProposal: newest?.state === "undecidable" ? newest.id : undefined,
    openForm: () => { setErrorKey(""); setApproverError(""); setExpiryError(""); setRefusedApprover(undefined); setFormOpen(true); },
    closeForm: () => {
      if (pending.current) return;
      setFormOpen(false);
      setApproverError("");
      setExpiryError("");
      setRefusedApprover(undefined);
    },
    openWithdraw: () => { setWithdrawErrorKey(""); setWithdrawOpen(true); },
    closeWithdraw: () => {
      if (pending.current) return;
      setWithdrawOpen(false);
      setWithdrawErrorKey("");
    },
    ownerAccessError,
  };
}

const notIndependentReasons: Record<NotIndependent, string> = {
  proposer: "exceptions.proposer",
  owner: "exceptions.owned",
  control_owner: "exceptions.controlOwner",
};

/**
 * Why the member cannot decide the exception alone, and what they can do instead. A control owner may own the
 * compensating control the exception relies on, so that control is named.
 */
export function notIndependentText(reason: NotIndependent, decision: "approved" | "rejected", compensating?: { controlTitle: string }) {
  const why = reason === "control_owner" && compensating
    ? translate("exceptions.compensatingOwner", { title: compensating.controlTitle })
    : translate(notIndependentReasons[reason]);
  return translate(decision === "approved" ? "exceptions.approvalAdvice" : "exceptions.rejectionAdvice", { why });
}
