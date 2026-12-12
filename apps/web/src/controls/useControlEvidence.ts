import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { attachEvidence, listEvidence, listEvidenceChoices, previewEvidence } from "./evidenceTransport";
import type { CheckCursor, CheckSummary, EvidenceLink, EvidencePreview } from "./evidenceTransport";
import type { Control } from "./transport";
import { invalidateControlData } from "./useControlRegister";

type Links = { links: EvidenceLink[]; nextBefore: string | null };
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
  const { id, revision } = control;
  const [page, setPage] = useState<Links>();
  const [listBusy, setListBusy] = useState(true);
  const [listError, setListError] = useState(false);
  const [stage, setStage] = useState<Stage>("closed");
  const [choices, setChoices] = useState<Choices>();
  const [preview, setPreview] = useState<EvidencePreview>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const listing = useRef<AbortController | null>(null);
  const interaction = useRef<AbortController | null>(null);

  const loadLinks = useCallback(async (before: string | null = null) => {
    listing.current?.abort();
    const controller = new AbortController();
    listing.current = controller;
    const { signal } = controller;
    setListBusy(true);
    setListError(false);
    try {
      const next = await listEvidence(access, id, before, withRequestTimeout(signal));
      if (signal.aborted) return;
      setPage((previous) => before && previous ? {
        links: [...previous.links, ...next.links.filter((link) => !previous.links.some((item) => item.id === link.id))],
        nextBefore: next.nextBefore,
      } : next);
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) setListError(true);
    } finally {
      if (!signal.aborted) setListBusy(false);
    }
  }, [access, id, onAccessError]);

  const initialRefresh = useRef(refreshToken);

  useEffect(() => {
    void loadLinks();
    return () => {
      listing.current?.abort();
      interaction.current?.abort();
    };
  }, [loadLinks]);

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

  function choose(cursor: CheckCursor | null = null) {
    setStage("choose");
    setPreview(undefined);
    if (!cursor) setChoices(undefined);
    return act(async (signal) => {
      const next = await listEvidenceChoices(access, cursor, withRequestTimeout(signal));
      if (signal.aborted) return;
      setChoices((previous) => cursor && previous ? {
        checks: [...previous.checks, ...next.checks.filter((check) => !previous.checks.some((item) => item.id === check.id))],
        nextCursor: next.nextCursor,
      } : next);
    }, "Could not load checks.");
  }

  function inspect(checkId: string) {
    return act(async (signal) => {
      const selected = await previewEvidence(access, checkId, withRequestTimeout(signal));
      if (signal.aborted) return;
      setPreview(selected);
      setStage("confirm");
    }, "Could not load that check. Select it again to retry.");
  }

  function back() {
    interaction.current?.abort();
    setStage("choose");
    setPreview(undefined);
    setBusy(false);
    setError("");
    if (!choices) void choose();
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
      toast.done("Evidence linked.");
      setStage("closed");
      void loadLinks();
      onEvidenceChange?.();
    }, "Could not link this evidence. The selection has not changed.");
  }

  return {
    page, listBusy, listError, stage, choices, preview, busy, error,
    loadLinks, choose, inspect, back, close, attach,
    reloadControl: () => act(onReloadControl, "Could not load the current control revision."),
  };
}
