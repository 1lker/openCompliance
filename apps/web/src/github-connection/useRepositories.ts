import { useTranslation } from "react-i18next";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError } from "../shared/apiError";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import {
  decideRepository,
  decisionFailure,
  listingFailureMessage,
  readRepositories,
  verifyRepositories,
  type DecisionFailure,
  type RepositoryDecisionInput,
  type RepositoryReport,
  type RepositoryScope,
} from "./repositories";

export type RepositoriesState =
  | { kind: "loading" | "error" | "unavailable" }
  | { kind: "ready"; report: RepositoryReport };

export type Decided = { ok: true } | { ok: false; failure: DecisionFailure };

export interface Repositories {
  state: RepositoriesState;
  verifying: boolean;
  reload: () => void;
  verify: () => Promise<void>;
  decide: (decision: RepositoryDecisionInput) => Promise<Decided>;
}

/**
 * The repositories the installation reached at the last verification, each with its decision. Access refusals
 * (401, 403) go to the page, which shows its sign-in and denied states; a missing connection (404) leaves the
 * section unavailable; every other failure keeps the last report and says so.
 */
export function useRepositories(
  scope: RepositoryScope,
  signal: AbortSignal,
  onAccessFailure: (failure: unknown) => boolean,
  onHealthChanged?: () => void,
  onDecisionSaved?: () => void,
): Repositories {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const [state, setState] = useState<RepositoriesState>({ kind: "loading" });
  const [verifying, setVerifying] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const pending = useRef(false);
  const accessFailure = useRef(onAccessFailure);
  const healthChanged = useRef(onHealthChanged);
  const decisionSaved = useRef(onDecisionSaved);
  const toast = useActionToast();
  const { workspaceId, memberId } = scope;

  useLayoutEffect(() => {
    accessFailure.current = onAccessFailure;
    healthChanged.current = onHealthChanged;
    decisionSaved.current = onDecisionSaved;
  });

  useEffect(() => {
    const controller = new AbortController();
    const requestSignal = AbortSignal.any([signal, controller.signal]);
    setState((current) => (current.kind === "ready" ? current : { kind: "loading" }));
    readRepositories({ workspaceId, memberId }, withRequestTimeout(requestSignal)).then(
      (report) => {
        if (!requestSignal.aborted) setState({ kind: "ready", report });
      },
      (failure: unknown) => {
        if (requestSignal.aborted || accessFailure.current(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) setState({ kind: "unavailable" });
        else setState((current) => (current.kind === "ready" ? current : { kind: "error" }));
      },
    );
    return () => controller.abort();
  }, [attempt, memberId, signal, workspaceId]);

  async function verify() {
    if (pending.current || signal.aborted) return;
    pending.current = true;
    setVerifying(true);
    try {
      const report = await verifyRepositories(
        { workspaceId, memberId },
        withRequestTimeout(signal, VERIFICATION_TIMEOUT_MS),
      );
      if (signal.aborted) return;
      setState({ kind: "ready", report });
      toast.done(tProvider("providers.github.repositoriesVerified"));
      healthChanged.current?.();
    } catch (failure) {
      if (!signal.aborted && !accessFailure.current(failure)) {
        toast.failed(listingFailureMessage(failure), { retry: () => void verify() });
        healthChanged.current?.();
      }
    } finally {
      pending.current = false;
      setVerifying(false);
    }
  }

  async function decide(decision: RepositoryDecisionInput): Promise<Decided> {
    try {
      const report = await decideRepository({ workspaceId, memberId }, decision, withRequestTimeout(signal));
      if (!signal.aborted) {
        setState({ kind: "ready", report });
        decisionSaved.current?.();
      }
      return { ok: true };
    } catch (failure) {
      if (!signal.aborted) accessFailure.current(failure);
      return { ok: false, failure: decisionFailure(failure) };
    }
  }

  return { state, verifying, reload: () => setAttempt((value) => value + 1), verify, decide };
}
