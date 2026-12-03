import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import {
  isValidMemberId,
  listAssignmentMembers,
  type AssignmentRole,
} from "./transport";

export interface UseAssignmentMembersOptions {
  access: WorkspaceAccess;
  role: AssignmentRole;
  value: string;
  onChange: (memberId: string) => void;
  onAuthFailure: (error?: ApiError) => void;
  onReturnedIdsChange?: (returnedIds: ReadonlySet<string>) => void;
}

function sameOperatorScope(
  pageAccess: WorkspaceAccess,
  activeAccess: WorkspaceAccess,
): boolean {
  return pageAccess.workspaceId === activeAccess.workspaceId
    && pageAccess.memberId === activeAccess.memberId
    && pageAccess.role === activeAccess.role;
}

function isAuthOrScopeError(failure: unknown): failure is ApiError {
  return failure instanceof ApiError
    && (failure.status === 401 || failure.status === 403 || failure.status === 404);
}

/**
 * Owns request cancellation, literal prefix search, cursor paging, auth-change clearing,
 * and returned-member-ID verification for `GET /api/workspace/members`.
 */
export function useAssignmentMembers({
  access,
  role,
  value,
  onChange,
  onAuthFailure,
  onReturnedIdsChange,
}: UseAssignmentMembersOptions) {
  const [isOpen, setIsOpenState] = useState(false);
  const [prefix, setPrefixState] = useState("");
  const [memberIds, setMemberIds] = useState<string[]>([]);
  const [nextAfter, setNextAfter] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState("");
  const [loadMoreError, setLoadMoreError] = useState("");
  const [returnedIds, setReturnedIds] = useState<ReadonlySet<string>>(() => new Set());

  const scopeKey = JSON.stringify([access.workspaceId, access.memberId, access.role, role]);
  const prevScopeKeyRef = useRef(scopeKey);
  const epochRef = useRef(0);
  const requestSeqRef = useRef(0);
  const controllerRef = useRef<AbortController | null>(null);

  const isOpenRef = useRef(isOpen);
  isOpenRef.current = isOpen;
  const prefixRef = useRef(prefix);
  prefixRef.current = prefix;
  const memberIdsRef = useRef(memberIds);
  memberIdsRef.current = memberIds;
  const nextAfterRef = useRef(nextAfter);
  nextAfterRef.current = nextAfter;
  const returnedIdsRef = useRef(returnedIds);
  returnedIdsRef.current = returnedIds;
  const valueRef = useRef(value);
  valueRef.current = value;

  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const onReturnedIdsChangeRef = useRef(onReturnedIdsChange);
  onReturnedIdsChangeRef.current = onReturnedIdsChange;

  const abortInFlight = useCallback(() => {
    requestSeqRef.current += 1;
    controllerRef.current?.abort();
    controllerRef.current = null;
  }, []);

  const clearCachedScope = useCallback((clearSelectedValue: boolean) => {
    epochRef.current += 1;
    abortInFlight();
    const empty = new Set<string>();
    returnedIdsRef.current = empty;
    setReturnedIds(empty);
    onReturnedIdsChangeRef.current?.(empty);
    memberIdsRef.current = [];
    setMemberIds([]);
    nextAfterRef.current = null;
    setNextAfter(null);
    prefixRef.current = "";
    setPrefixState("");
    setLoading(false);
    setLoadingMore(false);
    setError("");
    setLoadMoreError("");
    if (clearSelectedValue && valueRef.current !== "") {
      onChangeRef.current("");
    }
  }, [abortInFlight]);

  const handleAuthOrScopeFailure = useCallback((failure?: ApiError) => {
    clearCachedScope(true);
    onAuthFailureRef.current(failure);
  }, [clearCachedScope]);

  const recordReturnedIds = useCallback((ids: string[]) => {
    if (ids.length === 0) return;
    let changed = false;
    const next = new Set(returnedIdsRef.current);
    for (const id of ids) {
      if (!next.has(id)) {
        next.add(id);
        changed = true;
      }
    }
    if (changed) {
      returnedIdsRef.current = next;
      setReturnedIds(next);
      onReturnedIdsChangeRef.current?.(next);
    }
  }, []);

  const fetchFirstPage = useCallback((literalPrefix: string) => {
    abortInFlight();
    setError("");
    setLoadMoreError("");
    setLoadingMore(false);
    nextAfterRef.current = null;
    setNextAfter(null);
    memberIdsRef.current = [];
    setMemberIds([]);

    if (literalPrefix !== "" && !isValidMemberId(literalPrefix)) {
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    controllerRef.current = controller;
    const seq = requestSeqRef.current;
    const epoch = epochRef.current;
    setLoading(true);

    void listAssignmentMembers(
      {
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        role,
        ...(literalPrefix !== "" ? { prefix: literalPrefix } : {}),
      },
      AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
    ).then(
      (page) => {
        if (controller.signal.aborted || seq !== requestSeqRef.current || epoch !== epochRef.current) {
          return;
        }
        if (!sameOperatorScope(page.access, access)) {
          handleAuthOrScopeFailure(undefined);
          return;
        }
        recordReturnedIds(page.memberIds);
        memberIdsRef.current = page.memberIds;
        setMemberIds(page.memberIds);
        nextAfterRef.current = page.nextAfter;
        setNextAfter(page.nextAfter);
        setLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted || seq !== requestSeqRef.current || epoch !== epochRef.current) {
          return;
        }
        if (isAuthOrScopeError(failure)) {
          handleAuthOrScopeFailure(failure);
          return;
        }
        setLoading(false);
        setError("Could not load workspace members. Try again.");
      },
    );
  }, [abortInFlight, access, handleAuthOrScopeFailure, recordReturnedIds, role]);

  useEffect(() => {
    if (prevScopeKeyRef.current !== scopeKey) {
      prevScopeKeyRef.current = scopeKey;
      clearCachedScope(true);
      if (isOpenRef.current) {
        fetchFirstPage("");
      }
    }
  }, [clearCachedScope, fetchFirstPage, scopeKey]);

  useEffect(() => {
    return () => {
      abortInFlight();
    };
  }, [abortInFlight]);

  const handleOpenChange = useCallback((open: boolean) => {
    setIsOpenState(open);
    isOpenRef.current = open;
    if (open) {
      prefixRef.current = "";
      setPrefixState("");
      fetchFirstPage("");
    } else {
      abortInFlight();
      prefixRef.current = "";
      setPrefixState("");
      memberIdsRef.current = [];
      setMemberIds([]);
      nextAfterRef.current = null;
      setNextAfter(null);
      setLoading(false);
      setLoadingMore(false);
      setError("");
      setLoadMoreError("");
    }
  }, [abortInFlight, fetchFirstPage]);

  const setPrefix = useCallback((nextPrefix: string) => {
    prefixRef.current = nextPrefix;
    setPrefixState(nextPrefix);
    if (isOpenRef.current) {
      fetchFirstPage(nextPrefix);
    }
  }, [fetchFirstPage]);

  const retry = useCallback(() => {
    if (!isOpenRef.current) return;
    fetchFirstPage(prefixRef.current);
  }, [fetchFirstPage]);

  const loadMore = useCallback(async (): Promise<string | null> => {
    const cursor = nextAfterRef.current;
    const currentPrefix = prefixRef.current;
    if (!isOpenRef.current || loadingMore || cursor === null) return null;
    if (currentPrefix !== "" && !isValidMemberId(currentPrefix)) return null;

    abortInFlight();
    const controller = new AbortController();
    controllerRef.current = controller;
    const seq = requestSeqRef.current;
    const epoch = epochRef.current;
    setLoadingMore(true);
    setLoadMoreError("");

    try {
      const page = await listAssignmentMembers(
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          role,
          ...(currentPrefix !== "" ? { prefix: currentPrefix } : {}),
          after: cursor,
        },
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (controller.signal.aborted || seq !== requestSeqRef.current || epoch !== epochRef.current) {
        return null;
      }
      if (!sameOperatorScope(page.access, access)) {
        handleAuthOrScopeFailure(undefined);
        return null;
      }
      recordReturnedIds(page.memberIds);
      const seen = new Set(memberIdsRef.current);
      const appended = page.memberIds.filter((id) => !seen.has(id));
      const merged = [...memberIdsRef.current, ...appended];
      memberIdsRef.current = merged;
      setMemberIds(merged);
      nextAfterRef.current = page.nextAfter;
      setNextAfter(page.nextAfter);
      setLoadingMore(false);
      return appended[0] ?? null;
    } catch (failure: unknown) {
      if (controller.signal.aborted || seq !== requestSeqRef.current || epoch !== epochRef.current) {
        return null;
      }
      if (isAuthOrScopeError(failure)) {
        handleAuthOrScopeFailure(failure);
        return null;
      }
      setLoadingMore(false);
      setLoadMoreError("Could not load more members. Try again.");
      return null;
    }
  }, [abortInFlight, access, handleAuthOrScopeFailure, loadingMore, recordReturnedIds, role]);

  const isReturnedMember = useCallback(
    (memberId: string): boolean => returnedIdsRef.current.has(memberId),
    [],
  );

  const commitSelection = useCallback((memberId: string): boolean => {
    if (!returnedIdsRef.current.has(memberId)) {
      return false;
    }
    onChangeRef.current(memberId);
    return true;
  }, []);

  const isInvalidPrefix = prefix !== "" && !isValidMemberId(prefix);

  return {
    isOpen,
    handleOpenChange,
    prefix,
    setPrefix,
    isInvalidPrefix,
    memberIds,
    nextAfter,
    loading,
    loadingMore,
    error,
    loadMoreError,
    returnedIds,
    isReturnedMember,
    commitSelection,
    retry,
    loadMore,
  };
}
