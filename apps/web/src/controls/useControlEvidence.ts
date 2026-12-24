import { useTranslation } from "react-i18next";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useNumberedPages } from "../data/useNumberedPages";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { attachEvidence, listEvidence, listEvidenceChoices, previewEvidence } from "./evidenceTransport";
import type { CheckCursor, CheckSummary, EvidenceLink, EvidencePreview } from "./evidenceTransport";
import type { Control } from "./transport";
import { invalidateControlData } from "./useControlRegister";

type Links = { links: EvidenceLink[]; nextBefore: string | null };
const nextBeforeOf = (page: Links) => page.nextBefore;
type Choices = { checks: CheckSummary[]; nextCursor: CheckCursor | null };
type Stage = "closed" | "choose" | "confirm" | "stale-evidence" | "stale-control";

export function useControlEvidence(
  access: WorkspaceAccess,
  control: Control,
  onAccessError: (failure: unknown) => boolean,
  onReloadControl: (signal: AbortSignal) => Promise<unknown>,
  onEvidenceChange?: () => void,
  refreshToken?: number,
) {
  const { t } = useTranslation("controls-frameworks");
  const { id, revision } = control;
  const [stage, setStage] = useState<Stage>("closed");
  const [choices, setChoices] = useState<Choices>();
  const [search, setSearch] = useState("");
  const [preview, setPreview] = useState<EvidencePreview>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const interaction = useRef<AbortController | null>(null);

  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listEvidence(access, id, before, signal),
    [access, id],
  );
  const list = useNumberedPages<Links>(read, nextBeforeOf, onAccessError);
  const loadLinks = list.reload;

  const initialRefresh = useRef(refreshToken);

  useEffect(() => () => interaction.current?.abort(), []);

  useEffect(() => {
    if (refreshToken !== initialRefresh.current) {
      initialRefresh.current = refreshToken;
      void loadLinks();
    }
  }, [refreshToken, loadLinks]);

  async function act(operation: (signal: AbortSignal) => Promise<unknown>, failureMessage: string) {
    interaction.current?.abort();
    const controller = new AbortController();
    interaction.current = controller;
    const { signal } = controller;
    setBusy(true);
    setError("");
    try {
      await operation(signal);
    } catch (failure) {
      if (signal.aborted || onAccessError(failure)) return;
      if (failure instanceof ApiError && failure.status === 409 && failure.code === "revision_changed") {
        setStage("stale-control");
      } else if (failure instanceof ApiError && failure.status === 409 && failure.code === "evidence_revision_changed") {
        setStage("stale-evidence");
      } else {
        setError(failureMessage);
      }
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  function choose(cursor: CheckCursor | null = null, text = "") {
    setStage("choose");
    setPreview(undefined);
    setSearch(text);
    if (!cursor) setChoices(undefined);
    return loadChoices(cursor, text);
  }

  /** Lists the checks the text names; the ones listed stay until the answer replaces them. */
  function searchChecks(text: string) {
    setSearch(text);
    void loadChoices(null, text);
  }

  function loadChoices(cursor: CheckCursor | null, text: string) {
    return act(async (signal) => {
      const next = await listEvidenceChoices(access, cursor, text, withRequestTimeout(signal)).catch((failure: unknown) => {
        // The checks listed for an earlier search are not the answer to this one.
        if (!cursor && !signal.aborted) setChoices(undefined);
        throw failure;
      });
      if (signal.aborted) return;
      setChoices((previous) => cursor && previous ? {
        checks: [...previous.checks, ...next.checks.filter((check) => !previous.checks.some((item) => item.id === check.id))],
        nextCursor: next.nextCursor,
      } : next);
    }, t("couldNotLoadChecks"));
  }

  function inspect(checkId: string) {
    return act(async (signal) => {
      const selected = await previewEvidence(access, checkId, withRequestTimeout(signal));
      if (signal.aborted) return;
      setPreview(selected);
      setStage("confirm");
    }, t("couldNotLoadThatCheckSelectItAgain"));
  }

  function back() {
    interaction.current?.abort();
    setStage("choose");
    setPreview(undefined);
    setBusy(false);
    setError("");
    if (!choices) void choose(null, search);
  }

  function close() {
    interaction.current?.abort();
    setStage("closed");
    setBusy(false);
    setError("");
  }

  function attach() {
    if (stage !== "confirm" || !preview || busy) return;
    return act(async (signal) => {
      await attachEvidence(access, id, revision, preview, withRequestTimeout(signal));
      if (signal.aborted) return;
      invalidateControlData(queryClient, access);
      toast.done(t("evidenceLinkedText"));
      setStage("closed");
      void loadLinks();
      onEvidenceChange?.();
    }, t("couldNotLinkThisEvidenceTheSelectionHas"));
  }

  return {
    page: list.data, listBusy: list.busy, listError: list.failedPage === 1, list, stage, choices, preview, busy, error,
    loadLinks, search, searchChecks, choose, inspect, back, close, attach,
    reloadControl: () => act(onReloadControl, t("couldNotLoadTheCurrentControlRevision")),
  };
}
