import { useTranslation } from "react-i18next";
import { useInfiniteQuery, useMutation, useQueryClient, type InfiniteData } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { usePageInUrl } from "../data/usePageInUrl";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { myWorkKeys } from "../my-work/queries";
import { isScopeFailure, merge } from "../program-scope/useScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { refuseUnlessDeferred, stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import type { PersonRecord } from "../ui/Person";
import { riskRecordHref } from "./route";
import { invalidateIso27001Readiness, riskRegisterKeys } from "./queries";
import {
  createRisk,
  listRisks,
  readRisk,
  reviseRisk,
  sameRiskOrigin,
  type Risk,
  type RiskLevel,
  type RiskDefinition,
  type RiskListFilters,
  type RiskListPage,
} from "./transport";

type Receipt = { risk: Risk; confirmation: string; href?: string; state: "loading" | "error" };
type RiskPageParam = string | number | null;
type RiskInfiniteData = InfiniteData<RiskListPage, RiskPageParam>;

const DEFAULT_LIST_STATUS = "open";

function riskPin(risk: Risk) {
  return `${risk.id}:${risk.revision}`;
}

/** A revision read can omit the check exceptions the list loaded; they name the risk, not one revision. */
function keepListedExceptions(latest: Risk, listed?: Risk): Risk {
  return latest.exceptions.length > 0 || !listed ? latest : { ...latest, exceptions: listed.exceptions };
}

function appendUnique(existing: Risk[], incoming: Risk[]): Risk[] {
  const seen = new Set(existing.map((item) => item.id));
  const combined = [...existing];
  for (const item of incoming) {
    if (!seen.has(item.id)) {
      seen.add(item.id);
      combined.push(item);
    }
  }
  return combined;
}

function withOwnerIncluded(owners: readonly PersonRecord[], risk: Risk): PersonRecord[] {
  if (!risk.owner || owners.some((owner) => owner.id === risk.owner!.id)) return [...owners];
  return [...owners, risk.owner].sort((left, right) => {
    const byName = left.displayName.localeCompare(right.displayName, undefined, { sensitivity: "base" });
    return byName !== 0 ? byName : left.id.localeCompare(right.id);
  });
}

export function useRiskRegister(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  onSaved?: (riskId: string, created: boolean) => void,
  filters: RiskListFilters = {},
  /** The register's page, from 1, as the URL names it, and how to move the URL (`usePageInUrl`). */
  paging: { page: number; onPageChange: (page: number) => void } = { page: 1, onPageChange: () => undefined },
) {
  const { t } = useTranslation("policies-risks-checks");
  const onSavedRef = useRef(onSaved);
  onSavedRef.current = onSaved;
  const normalizedFilters = useMemo<RiskListFilters>(() => ({
    q: filters.q?.trim() ?? "",
    ...(filters.owner ? { owner: filters.owner } : {}),
    ...(filters.treatment ? { treatment: filters.treatment } : {}),
    ...(filters.status ? { status: filters.status } : {}),
    ...(filters.rating ? { rating: filters.rating } : {}),
    ...(filters.sort && filters.sort !== "newest" ? { sort: filters.sort } : {}),
  }), [filters.owner, filters.q, filters.rating, filters.sort, filters.status, filters.treatment]);
  // The register opens on its Open list (`status=open`), so that list with nothing else narrowing it is the default
  // one a saved risk is written into; a risk is written there only while it is open.
  const isFiltered = Boolean(
    normalizedFilters.q
    || normalizedFilters.owner
    || normalizedFilters.treatment
    || (normalizedFilters.status && normalizedFilters.status !== DEFAULT_LIST_STATUS)
    || normalizedFilters.rating,
  );
  const isSorted = Boolean(normalizedFilters.sort && normalizedFilters.sort !== "newest");
  const isDefaultList = !isFiltered && !isSorted;
  const defaultListKeyHash = useMemo(
    () => JSON.stringify(riskRegisterKeys.risks(access, { status: DEFAULT_LIST_STATUS })),
    [access],
  );
  const queryKey = useMemo(() => riskRegisterKeys.risks(access, normalizedFilters), [access, normalizedFilters]);
  const queryClient = useQueryClient();
  const lifetime = useRef<AbortController | null>(null);
  const keyHash = JSON.stringify(queryKey);
  const [reinstated, setReinstated] = useState(0);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [keyHash, reinstated]);

  const { withdrawn: outOfScope, withdraw, readByHand } = useScopeWithdrawal({
    queryKey,
    scope: String(reinstated),
    onWithdraw: (failure) => {
      lifetime.current?.abort();
      if (isAuthError(failure)) onAccessChange(failure);
    },
  });

  const query = useInfiniteQuery<RiskListPage, Error, RiskInfiniteData, typeof queryKey, RiskPageParam>({
    queryKey,
    queryFn: ({ pageParam, signal }) => listRisks(access, pageParam, withRequestTimeout(signal), normalizedFilters),
    initialPageParam: null as RiskPageParam,
    getNextPageParam: (last, allPages): RiskPageParam | undefined => (
      isSorted
        ? (last.hasMore ? allPages.length + 1 : undefined)
        : (last.nextBefore ?? undefined)
    ),
    enabled: !outOfScope,
  });

  /** For a failure the session already heard of: a TanStack Query read or write tells it on its own. */
  const withdrawScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    // A refused save in an open risk drawer: it holds the refusal with what was typed, and the register stays.
    if (isAuthError(failure)) stopUnlessDeferred(() => withdraw(failure));
    else withdraw(failure);
    return true;
  }, [withdraw]);

  /** A refused read, such as the detail of a risk not on the page: it withdraws the register, also behind an open drawer. */
  const withdrawRead = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    withdraw(failure);
    return true;
  }, [withdraw]);

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    if (isAuthError(failure)) refuseUnlessDeferred(onAccessChange, failure, () => withdraw(failure));
    else withdraw(failure);
    return true;
  }, [onAccessChange, withdraw]);

  const data = outOfScope ? undefined : query.data;
  // One page at a time, the one the URL names.
  const { page: askedPage, onPageChange } = paging;
  const loadedPages = data?.pages.length ?? 0;
  const nextPageError = query.isFetchNextPageError;
  const listBusy = query.isFetching;
  const { fetchNextPage } = query;
  const readNext = useCallback(() => readByHand(() => fetchNextPage()), [fetchNextPage, readByHand]);
  const { index: shownIndex, reaching, pageFailed } = usePageInUrl({
    key: keyHash,
    page: askedPage,
    loaded: loadedPages,
    hasMore: query.hasNextPage,
    failed: nextPageError,
    busy: listBusy,
    isEmpty: (index) => data?.pages[index]?.items.length === 0,
    readNext,
    onPageChange,
  });
  const page = useMemo<RiskListPage | undefined>(() => {
    const shown = data?.pages[shownIndex];
    if (!data || !shown || reaching) return undefined;
    return {
      items: isSorted ? appendUnique([], shown.items) : merge([], shown.items),
      nextBefore: shown.nextBefore,
      hasMore: shownIndex < data.pages.length - 1 || shown.hasMore,
      owners: data.pages[0]?.owners ?? [],
      ...(shown.counts ? { counts: shown.counts } : {}),
    };
  }, [data, isSorted, reaching, shownIndex]);

  const status: "loading" | "ready" | "error" | "unavailable" = outOfScope
    ? "unavailable"
    : (query.isFetching && !data) || reaching
      ? "loading"
      : query.isError && !nextPageError ? "error" : data ? "ready" : "loading";
  const loadedAt = data && query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined;

  const records = useMemo(() => ({
    page,
    loadedAt,
    status,
    busy: listBusy,
    /** The page on screen, 1-based. */
    pageNumber: shownIndex + 1,
    /** The page the URL asked for could not be read, and the page read last is still on screen. */
    pageFailed,
    /** Reads the page that failed again. */
    retryPage: () => {
      if (!listBusy) readByHand(() => fetchNextPage());
    },
    load: (next: RiskPageParam = null) => {
      if (listBusy) return;
      readByHand(() => (next === null ? query.refetch() : query.fetchNextPage()));
    },
    withdrawScope,
    withdrawRead,
    rejectScope,
    reinstate: () => { if (outOfScope) setReinstated((count) => count + 1); },
    mutationSignal: () => lifetime.current?.signal,
    remember: (item: Risk) => {
      if (!isDefaultList) return;
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.wholeList(access, normalizedFilters), exact: true });
      const cached = queryClient.getQueryData<RiskInfiniteData>(queryKey);
      const listed = cached?.pages.some((entry) => entry.items.some(({ id }) => id === item.id)) ?? false;
      const only = cached?.pages.length === 1 ? cached.pages[0] : undefined;
      const fitsOnOnlyPage = only !== undefined && !only.hasMore && only.items.length < REGISTER_PAGE_SIZE;
      if (!listed && !item.closure && !fitsOnOnlyPage) {
        // A new risk moves rows between pages, so the pages read are read again instead of one taking an extra row.
        void queryClient.invalidateQueries({ queryKey, exact: true });
        return;
      }
      queryClient.setQueryData<RiskInfiniteData>(queryKey, (current) => {
        if (!current) return current;
        return {
          ...current,
          pages: current.pages.map((entry, index) => {
            const owners = index === 0 ? withOwnerIncluded(entry.owners, item) : entry.owners;
            // A risk keeps its place on its page, a new one joins the only page, and a closed one leaves the Open list.
            const kept = entry.items.filter(({ id }) => id !== item.id);
            return {
              ...entry,
              owners,
              items: item.closure
                ? kept
                : listed
                  ? entry.items.map((existing) => (existing.id === item.id ? item : existing))
                  : [...kept, ...(index === 0 ? [item] : [])],
            };
          }),
        };
      });
      // The local splice cannot supply the server's Open and Closed totals.
      // A list read that was already on its way would put the older record back.
      if ((item.closure ? listed : !listed) || queryClient.isFetching({ queryKey, exact: true }) > 0) {
        void queryClient.invalidateQueries({ queryKey, exact: true });
      }
    },
  }), [access, fetchNextPage, isDefaultList, listBusy, loadedAt, normalizedFilters, outOfScope, page, pageFailed, query, queryClient, queryKey, readByHand,
    rejectScope, shownIndex, status, withdrawRead, withdrawScope]);

  const invalidateLists = useCallback(() => {
    if (isDefaultList) {
      void queryClient.invalidateQueries({
        queryKey: riskRegisterKeys.riskLists(access),
        predicate: (cached) => JSON.stringify(cached.queryKey) !== defaultListKeyHash,
      });
      return;
    }
    void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
  }, [access, defaultListKeyHash, isDefaultList, queryClient]);

  const saveRisk = useMutation({
    mutationFn: ({ reference, input, requestId, signal }: {
      reference: Risk | undefined; input: RiskDefinition; requestId: string; signal: AbortSignal;
    }) => reference
      ? reviseRisk(access, reference, input, requestId, signal)
      : createRisk(access, input, requestId, signal),
    onSuccess: ({ risk }) => {
      invalidateLists();
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.revisions(access, risk.id), exact: true });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      void invalidateIso27001Readiness(queryClient, access);
    },
  });
  const [form, setForm] = useState<"new" | RiskLevel | Risk>();
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const [errorKey, setErrorKey] = useState("");
  const error = errorKey && t(errorKey);
  const [receipt, setReceipt] = useState<Receipt>();
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());
  const initial = typeof form === "string" ? undefined : form;
  const initialRating = typeof form === "string" && form !== "new" ? form : undefined;

  function remember(risk: Risk) {
    const kept = keepListedExceptions(risk, records.page?.items.find(({ id }) => id === risk.id));
    records.remember(kept);
    // A risk that was just closed has left the default (Open) list, so the record page or peek open on it reads its
    // detail entry from now on; writing it keeps that screen on the saved risk instead of a loading state.
    if (!isDefaultList || kept.closure || queryClient.getQueryData(riskRegisterKeys.detail(access, kept.id)) !== undefined) {
      queryClient.setQueryData(riskRegisterKeys.detail(access, kept.id), kept);
    }
  }

  function forget(id: string) {
    queryClient.setQueriesData<RiskInfiniteData>(
      { queryKey: riskRegisterKeys.riskLists(access) },
      (current) => current && {
        ...current,
        pages: current.pages.map((entry) => ({
          ...entry,
          items: entry.items.filter((item) => item.id !== id),
        })),
      },
    );
    queryClient.removeQueries({ queryKey: riskRegisterKeys.detail(access, id), exact: true });
    void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
  }

  function refreshAfterBulk(riskIds: readonly string[]) {
    void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
    for (const riskId of riskIds) {
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.detail(access, riskId), exact: true });
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.revisions(access, riskId), exact: true });
    }
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    void invalidateIso27001Readiness(queryClient, access);
  }

  async function act(
    run: (signal: AbortSignal) => Promise<unknown>,
    onFailure: (failure: unknown) => void,
    handleScope: (failure: unknown) => boolean = records.rejectScope,
  ) {
    const signal = records.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    setErrorKey("");
    try {
      await run(signal);
    } catch (failure) {
      if (!signal.aborted && !handleScope(failure)) onFailure(failure);
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  async function readLatest(reference: Risk, minimum: number, signal: AbortSignal) {
    const latest = await readRisk(access, reference.id, withRequestTimeout(signal));
    if (!sameRiskOrigin(reference, latest) || latest.revision < minimum) {
      throw new Error(t("risks.currentUnavailable"));
    }
    return latest;
  }

  /** Reads the risk again, at `minimum` or a later revision: by default the one after `reference`. */
  async function reloadRisk(reference: Risk, signal: AbortSignal, minimum = reference.revision + 1) {
    const latest = await readLatest(reference, minimum, signal);
    if (!signal.aborted) remember(latest);
    return latest;
  }

  async function confirmReceipt(saved: Receipt, signal: AbortSignal) {
    setReceipt({ ...saved, state: "loading" });
    try {
      const current = records.page?.items.find(({ id }) => id === saved.risk.id);
      const minimum = Math.max(saved.risk.revision, current?.revision ?? 0);
      const latest = await readLatest(saved.risk, minimum, signal);
      if (signal.aborted) return;
      remember(latest);
      onSavedRef.current?.(latest.id, false);
      toast.done(saved.confirmation, saved.href ? { href: saved.href } : undefined);
      setReceipt(undefined);
    } catch (failure) {
      if (!signal.aborted && !records.rejectScope(failure)) setReceipt({ ...saved, state: "error" });
    }
  }

  function save(input: RiskDefinition) {
    if (!form || receipt) return;
    const key = JSON.stringify([initial ? riskPin(initial) : null, input]);
    return act(async (signal) => {
      let requestId = requests.current.get(key);
      if (!requestId) {
        requestId = createRequestId();
        requests.current.set(key, requestId);
      }
      const result = await saveRisk.mutateAsync({ reference: initial, input, requestId, signal: withRequestTimeout(signal) })
        .catch(async (failure: unknown) => {
          if (!initial || !(failure instanceof ApiError && failure.status === 409 && failure.code === "revision_changed")) throw failure;
          // The form takes the newer revision and keeps what the person entered (`useNewerRecord`).
          // A review may have moved only its date, at the same revision.
          const latest = await reloadRisk(initial, signal, initial.revision).catch((unread: unknown) => {
            // Unlike the save, this read has not told the session of a refusal yet.
            if (!isAuthError(unread)) throw unread;
            records.rejectScope(unread);
            return undefined;
          });
          if (latest?.revision === initial.revision && latest.review?.nextReviewOn === initial.review?.nextReviewOn) throw failure;
          if (latest && !signal.aborted) setForm(latest);
          return undefined;
        });
      if (signal.aborted || !result) return;
      requests.current.delete(key);
      const isCreate = !initial;
      const message = isCreate ? t("risks.saved") : t("risks.reassessmentSaved");
      setForm(undefined);
      if (result.status === 200) {
        const href = isCreate ? riskRecordHref(result.risk.id) : undefined;
        await confirmReceipt({ risk: result.risk, confirmation: message, href, state: "loading" }, signal);
      } else {
        remember(result.risk);
        onSavedRef.current?.(result.risk.id, isCreate);
        toast.done(message);
      }
    }, (failure) => {
      if (failure instanceof ApiError && failure.code === "request_id_reused") {
        requests.current.delete(key);
        setErrorKey("risks.saveConflict");
      } else if (initial && failure instanceof ApiError && failure.status === 409 && failure.code === "risk_closed") {
        setErrorKey("risks.closedBeforeSave");
      } else if (failure instanceof ApiError && failure.code === "invalid_review_date") {
        setErrorKey("risks.invalidReviewDate");
      } else {
        setErrorKey("risks.saveFailed");
      }
    }, records.withdrawScope);
  }

  return {
    records, form, initial, initialRating, busy, error, receipt, save, reloadRisk, remember, forget, invalidateLists, refreshAfterBulk,
    retryReceipt: () => { if (receipt) void act((signal) => confirmReceipt(receipt, signal), () => undefined); },
    openForm: (risk: "new" | RiskLevel | Risk) => {
      setErrorKey("");
      setForm(risk);
    },
    closeForm: () => setForm(undefined),
  };
}
