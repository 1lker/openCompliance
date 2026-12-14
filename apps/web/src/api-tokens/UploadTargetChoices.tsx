import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import type { SearchableItem, TypeaheadStatus } from "@astryxdesign/core/Typeahead";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { PageFailure } from "../ui/layout";
import { SearchPicker, type SearchAnswer, type SearchPickerWords } from "../ui/pickers/SearchPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { apiTokenUploadTargetKeys, type UploadTargetKind } from "./queries";
import type { UploadTargetPage } from "./transport";

/** What the form needs of one list of upload targets, read a page at a time. */
export type UploadTargets<T> = {
  query: {
    isPending: boolean;
    isError: boolean;
    isFetching: boolean;
    data: unknown;
    isFetchNextPageError: boolean;
    isFetchingNextPage: boolean;
    hasNextPage: boolean;
    refetch: () => unknown;
    fetchNextPage: () => unknown;
  };
  choices: T[];
  /** The list is out of this member's scope: what was read is withdrawn and none is read again. */
  outOfScope: boolean;
  /** Starts a read the person asked for, unless the list is withdrawn. */
  readByHand: (read: () => unknown) => void;
  /** Withdraws the list for a failure its own read did not see, such as the picker's search. */
  withdraw: (failure: unknown) => void;
};

/**
 * One list the create form offers, as the custom rules are: out of scope (the session changed under the read, or the
 * list is not this member's to read), the targets read before are withdrawn and none is read again.
 */
export function useUploadTargets<T>({ name, access, enabled, read, onWithdrawn, onAccessChange }: {
  name: UploadTargetKind;
  access: WorkspaceAccess;
  enabled: boolean;
  read: (access: WorkspaceAccess, after: string | null, signal: AbortSignal) => Promise<UploadTargetPage<T>>;
  onWithdrawn: () => void;
  onAccessChange: (error?: ApiError) => void;
}): UploadTargets<T> {
  const key = apiTokenUploadTargetKeys.list(name, access);
  const { withdrawn: outOfScope, readByHand, withdraw } = useScopeWithdrawal({
    queryKey: key,
    onWithdraw: (failure) => {
      onWithdrawn();
      if (failure instanceof ControlScopeError) onAccessChange();
    },
  });
  const query = useInfiniteQuery({
    queryKey: key,
    queryFn: ({ pageParam, signal }) => read(access, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextAfter,
    enabled: enabled && !outOfScope,
  });
  const choices = useMemo(
    () => (outOfScope ? [] : query.data?.pages.flatMap((page) => page.items) ?? []),
    [outOfScope, query.data],
  );
  return { query, choices, outOfScope, readByHand, withdraw };
}

/** Why the form cannot be sent while neither list has a target to choose, or nothing when one has. */
export function noUploadTargetToChoose(lists: ReadonlyArray<{
  choices: readonly unknown[];
  outOfScope: boolean;
  query: { isPending: boolean; isError: boolean; isFetchNextPageError: boolean; data: unknown };
}>) {
  if (lists.some((list) => list.choices.length > 0)) return undefined;
  const readable = lists.filter((list) => !list.outOfScope);
  if (!readable.length) return "The evidence requests and controls cannot be read for this token.";
  if (readable.some((list) => list.query.isPending)) return "Wait for the evidence requests and controls to load.";
  if (readable.some((list) => !list.query.data || (list.query.isError && !list.query.isFetchNextPageError))) {
    return "Retry loading the evidence requests and controls to choose one.";
  }
  return "A token that uploads evidence needs at least one evidence request or control.";
}

/** One list of targets with the states it passes through: loading, failed, empty, out of scope. Once the first
 * targets are read, the person picks from a search that asks the server, so every target can be found. */
export function UploadTargetChoices<T>({ access, label, description, subject, emptyTitle, emptyDescription, targets, search,
  toItem, words, value, isDisabled, status, onChange, onAccessChange }: {
  access: WorkspaceAccess;
  label: string;
  description: string;
  /** The plural the messages name: "evidence requests". */
  subject: string;
  emptyTitle: string;
  emptyDescription: string;
  targets: UploadTargets<T>;
  search: (access: WorkspaceAccess, text: string, signal: AbortSignal) => Promise<SearchAnswer<T>>;
  toItem: (target: T) => SearchableItem;
  words: SearchPickerWords;
  value: SearchableItem[];
  isDisabled: boolean;
  status: TypeaheadStatus | undefined;
  onChange: (next: SearchableItem[]) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { query, choices, outOfScope, readByHand } = targets;
  if (outOfScope) {
    return (
      <PageFailure
        kind="denied"
        announcement="status"
        title={`The ${subject} cannot be read.`}
        description="Reload the page to read them again."
      />
    );
  }
  if (query.isPending) {
    return <RegionSkeleton label={`Loading ${subject}`} rows={3} />;
  }
  const retryButton = (
    <Button label="Retry" aria-label={`Retry loading ${subject}`} variant="secondary"
      isLoading={query.isFetching && !query.isFetchingNextPage} onClick={() => readByHand(query.refetch)} />
  );
  if (!query.data) {
    return <PageFailure kind="load" title={`Could not load the ${subject}.`} action={retryButton} />;
  }
  const refreshError = query.isError && !query.isFetchNextPageError ? (
    <PageFailure kind="load" title={`Could not load the ${subject}.`} action={retryButton} />
  ) : null;
  if (!choices.length) {
    return (
      <>
        {refreshError}
        <EmptyState isCompact headingLevel={3} title={emptyTitle} description={emptyDescription} />
      </>
    );
  }
  return (
    <>
      {refreshError}
      <SearchPicker<T> access={access} label={label} description={description} isMultiple value={value}
        isDisabled={isDisabled} status={status} search={search} toItem={toItem} words={words} onChange={onChange}
        onAccessError={(failure) => {
          // A search out of scope withdraws the list and what was chosen from it, as the list's own read does.
          targets.withdraw(failure);
          if (isAuthError(failure)) onAccessChange(failure);
        }} />
    </>
  );
}

/**
 * The chosen targets a settled read shows are gone: the read lists targets by ID, so a chosen ID that it passed over,
 * or that a read with nothing after it does not hold, no longer exists for this member. Chosen targets past the read
 * stay: only the server knows about them.
 */
export function withoutGoneTargets(chosen: SearchableItem[], read: ReadonlyArray<{ id: string }>, readsAll: boolean) {
  if (!chosen.length) return chosen;
  const shown = new Set(read.map(({ id }) => id));
  const last = read.length ? BigInt(read[read.length - 1]!.id) : null;
  const kept = chosen.filter(({ id }) => shown.has(id) || (!readsAll && (last === null || BigInt(id) > last)));
  return kept.length === chosen.length ? chosen : kept;
}
