import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import {
  listAudienceGroupsPage,
  type PolicyAudienceGroup,
  type PolicyAudienceRuleGroup,
} from "./transport";

export type AudienceGroupSummary = Pick<PolicyAudienceGroup, "id" | "name" | "memberCount"> &
  Partial<Pick<PolicyAudienceGroup, "description" | "members">>;

export type UseAudienceGroupsPickerOptions = {
  access: WorkspaceAccess;
  enabled: boolean;
  seedGroups?: readonly PolicyAudienceRuleGroup[];
  onScopeError: (failure: unknown) => void;
};

export type AudienceGroupsPickerState = {
  groups: readonly PolicyAudienceGroup[];
  knownById: ReadonlyMap<string, AudienceGroupSummary>;
  hasMore: boolean;
  loading: boolean;
  hasLoaded: boolean;
  loadingMore: boolean;
  error: string;
  loadMore: () => void;
  retry: () => void;
  /** Puts a group that was just created at the top of the list, where the next read has it too. */
  add: (group: PolicyAudienceGroup) => void;
};

/**
 * Cursor-paginated audience groups picker with per-request timeouts. Retains loaded groups and
 * typed seeded rule summaries in `knownById` (upgrading to full group details once their page
 * loads) without imposing a client-side page cap.
 */
export function useAudienceGroupsPicker({
  access,
  enabled,
  seedGroups,
  onScopeError,
}: UseAudienceGroupsPickerOptions): AudienceGroupsPickerState {
  const { t } = useTranslation("policies-risks-checks");
  const scopeKey = sessionScopeKey(access).join("\0");
  const [groups, setGroups] = useState<PolicyAudienceGroup[]>([]);
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [hasLoaded, setHasLoaded] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const error = errorKey && t(errorKey);
  const [failedAction, setFailedAction] = useState<"initial" | "more" | null>(null);
  const [loadedById, setLoadedById] = useState<Map<string, PolicyAudienceGroup>>(() => new Map());
  const [reloadNonce, setReloadNonce] = useState(0);

  const fetchAbortRef = useRef<AbortController | null>(null);
  const moreAbortRef = useRef<AbortController | null>(null);
  const accessRef = useRef(access);
  accessRef.current = access;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  useEffect(() => {
    setLoadedById(new Map());
    setGroups([]);
    setNextBefore(null);
    setHasLoaded(false);
    setErrorKey("");
    setFailedAction(null);
  }, [scopeKey]);

  useEffect(() => () => {
    fetchAbortRef.current?.abort();
    fetchAbortRef.current = null;
    moreAbortRef.current?.abort();
    moreAbortRef.current = null;
  }, []);

  useEffect(() => {
    if (!enabled) {
      fetchAbortRef.current?.abort();
      fetchAbortRef.current = null;
      moreAbortRef.current?.abort();
      moreAbortRef.current = null;
      setLoading(false);
      setLoadingMore(false);
      setErrorKey("");
      setFailedAction(null);
      setHasLoaded(false);
      setLoadedById(new Map());
      setGroups([]);
      setNextBefore(null);
      return undefined;
    }

    fetchAbortRef.current?.abort();
    moreAbortRef.current?.abort();
    moreAbortRef.current = null;
    const controller = new AbortController();
    fetchAbortRef.current = controller;
    setGroups([]);
    setNextBefore(null);
    setLoading(true);
    setLoadingMore(false);
    setErrorKey("");
    setFailedAction(null);

    void listAudienceGroupsPage(
      accessRef.current,
      { before: null },
      withRequestTimeout(controller.signal),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        setGroups(page.groups);
        setNextBefore(page.nextBefore);
        setLoadedById((prev) => {
          const next = new Map(prev);
          for (const group of page.groups) {
            next.set(group.id, group);
          }
          return next;
        });
        setHasLoaded(true);
        setLoading(false);
        setErrorKey("");
        setFailedAction(null);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setLoading(false);
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          return;
        }
        setFailedAction("initial");
        setErrorKey("ack.loadGroupsFailed");
      },
    );

    return () => {
      controller.abort();
      if (fetchAbortRef.current === controller) fetchAbortRef.current = null;
    };
  }, [enabled, reloadNonce, scopeKey]);

  const loadMore = useCallback(() => {
    if (!enabled || loading || loadingMore || nextBefore === null) return;
    const cursor = nextBefore;
    moreAbortRef.current?.abort();
    const controller = new AbortController();
    moreAbortRef.current = controller;
    setLoadingMore(true);
    setErrorKey("");
    setFailedAction(null);

    void listAudienceGroupsPage(
      accessRef.current,
      { before: cursor },
      withRequestTimeout(controller.signal),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        setGroups((prev) => {
          const seen = new Set(prev.map((group) => group.id));
          const appended = page.groups.filter((group) => !seen.has(group.id));
          return appended.length > 0 ? [...prev, ...appended] : prev;
        });
        setNextBefore(page.nextBefore);
        setLoadedById((prev) => {
          const next = new Map(prev);
          for (const group of page.groups) {
            next.set(group.id, group);
          }
          return next;
        });
        setLoadingMore(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setLoadingMore(false);
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          return;
        }
        setFailedAction("more");
        setErrorKey("ack.loadMoreGroupsFailed");
      },
    ).finally(() => {
      if (moreAbortRef.current === controller) moreAbortRef.current = null;
    });
  }, [enabled, loading, loadingMore, nextBefore]);

  const retry = useCallback(() => {
    if (failedAction === "more" && nextBefore !== null) {
      loadMore();
      return;
    }
    setReloadNonce((value) => value + 1);
  }, [failedAction, loadMore, nextBefore]);

  const add = useCallback((group: PolicyAudienceGroup) => {
    setGroups((prev) => [group, ...prev.filter(({ id }) => id !== group.id)]);
    setLoadedById((prev) => new Map(prev).set(group.id, group));
  }, []);

  const knownById = useMemo<ReadonlyMap<string, AudienceGroupSummary>>(() => {
    const merged = new Map<string, AudienceGroupSummary>();
    if (seedGroups) {
      for (const group of seedGroups) {
        merged.set(group.id, group);
      }
    }
    for (const [id, group] of loadedById) {
      merged.set(id, group);
    }
    return merged;
  }, [loadedById, seedGroups]);

  return {
    groups,
    knownById,
    hasMore: nextBefore !== null,
    loading,
    hasLoaded,
    loadingMore,
    error,
    loadMore,
    retry,
    add,
  };
}
