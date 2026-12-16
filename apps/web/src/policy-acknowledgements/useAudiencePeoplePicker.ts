import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import {
  listAudiencePeople,
  type PolicyAudienceRulePerson,
  type PolicyDirectoryPerson,
} from "./transport";

export type AudiencePersonSummary = Pick<
  PolicyDirectoryPerson,
  "id" | "memberId" | "displayName" | "email" | "active"
> &
  Partial<Pick<PolicyDirectoryPerson, "department" | "memberRole" | "activeWorkspaceExclusion">>;

export type UseAudiencePeoplePickerOptions = {
  access: WorkspaceAccess;
  enabled: boolean;
  activeOnly?: boolean;
  seedPeople?: readonly PolicyAudienceRulePerson[];
  onScopeError: (failure: unknown) => void;
};

export type AudiencePeoplePickerState = {
  people: readonly PolicyDirectoryPerson[];
  knownById: ReadonlyMap<string, AudiencePersonSummary>;
  searchQuery: string;
  setSearchQuery: (query: string) => void;
  trimmedQuery: string;
  hasMore: boolean;
  hasMultiplePages: boolean;
  loading: boolean;
  hasLoaded: boolean;
  loadingMore: boolean;
  error: string;
  loadMore: () => void;
  retry: () => void;
};

/**
 * Cursor-paginated directory people picker with live server-side `?q=` search and per-request
 * timeouts. Retains loaded and seeded summaries in `knownById` so selections remain labeled across
 * searches and pages without imposing a client-side page cap.
 */
export function useAudiencePeoplePicker({
  access,
  enabled,
  activeOnly,
  seedPeople,
  onScopeError,
}: UseAudiencePeoplePickerOptions): AudiencePeoplePickerState {
  const { t } = useTranslation("policies-risks-checks");
  const scopeKey = sessionScopeKey(access).join("\0");
  const [searchQuery, setSearchQuery] = useState("");
  const trimmedQuery = searchQuery.trim();
  const [people, setPeople] = useState<PolicyDirectoryPerson[]>([]);
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [hasLoaded, setHasLoaded] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [hasMultiplePages, setHasMultiplePages] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const error = errorKey && t(errorKey);
  const [failedAction, setFailedAction] = useState<"initial" | "more" | null>(null);
  const [loadedById, setLoadedById] = useState<Map<string, PolicyDirectoryPerson>>(() => new Map());
  const [reloadNonce, setReloadNonce] = useState(0);

  const fetchAbortRef = useRef<AbortController | null>(null);
  const moreAbortRef = useRef<AbortController | null>(null);
  const accessRef = useRef(access);
  accessRef.current = access;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  useEffect(() => {
    setLoadedById(new Map());
    setPeople([]);
    setNextBefore(null);
    setHasLoaded(false);
    setHasMultiplePages(false);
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
      setSearchQuery("");
      setHasLoaded(false);
      setHasMultiplePages(false);
      setLoadedById(new Map());
      setPeople([]);
      setNextBefore(null);
      return undefined;
    }

    fetchAbortRef.current?.abort();
    moreAbortRef.current?.abort();
    moreAbortRef.current = null;
    const controller = new AbortController();
    fetchAbortRef.current = controller;
    setPeople([]);
    setNextBefore(null);
    setLoading(true);
    setLoadingMore(false);
    setErrorKey("");
    setFailedAction(null);

    void listAudiencePeople(
      accessRef.current,
      { active: activeOnly, q: trimmedQuery || undefined, before: null },
      withRequestTimeout(controller.signal),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        setPeople(page.people);
        setNextBefore(page.nextBefore);
        if (page.nextBefore !== null) setHasMultiplePages(true);
        setLoadedById((prev) => {
          const next = new Map(prev);
          for (const person of page.people) {
            next.set(person.id, person);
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
        setErrorKey("ack.loadPeopleFailed");
      },
    );

    return () => {
      controller.abort();
      if (fetchAbortRef.current === controller) fetchAbortRef.current = null;
    };
  }, [activeOnly, enabled, reloadNonce, scopeKey, trimmedQuery]);

  const loadMore = useCallback(() => {
    if (!enabled || loading || loadingMore || nextBefore === null) return;
    const cursor = nextBefore;
    const query = trimmedQuery;
    moreAbortRef.current?.abort();
    const controller = new AbortController();
    moreAbortRef.current = controller;
    setLoadingMore(true);
    setErrorKey("");
    setFailedAction(null);

    void listAudiencePeople(
      accessRef.current,
      { active: activeOnly, q: query || undefined, before: cursor },
      withRequestTimeout(controller.signal),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        setPeople((prev) => {
          const seen = new Set(prev.map((person) => person.id));
          const appended = page.people.filter((person) => !seen.has(person.id));
          return appended.length > 0 ? [...prev, ...appended] : prev;
        });
        setNextBefore(page.nextBefore);
        if (page.nextBefore !== null) setHasMultiplePages(true);
        setLoadedById((prev) => {
          const next = new Map(prev);
          for (const person of page.people) {
            next.set(person.id, person);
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
        setErrorKey("ack.loadMorePeopleFailed");
      },
    ).finally(() => {
      if (moreAbortRef.current === controller) moreAbortRef.current = null;
    });
  }, [activeOnly, enabled, loading, loadingMore, nextBefore, trimmedQuery]);

  const retry = useCallback(() => {
    if (failedAction === "more" && nextBefore !== null) {
      loadMore();
      return;
    }
    setReloadNonce((value) => value + 1);
  }, [failedAction, loadMore, nextBefore]);

  const knownById = useMemo<ReadonlyMap<string, AudiencePersonSummary>>(() => {
    const merged = new Map<string, AudiencePersonSummary>();
    if (seedPeople) {
      for (const person of seedPeople) {
        merged.set(person.id, person);
      }
    }
    for (const [id, person] of loadedById) {
      merged.set(id, person);
    }
    return merged;
  }, [loadedById, seedPeople]);

  return {
    people,
    knownById,
    searchQuery,
    setSearchQuery,
    trimmedQuery,
    hasMore: nextBefore !== null,
    hasMultiplePages,
    loading,
    hasLoaded,
    loadingMore,
    error,
    loadMore,
    retry,
  };
}
