import { translate } from "../i18n/activity-tokens";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import type { SearchableItem, TypeaheadStatus } from "@astryxdesign/core/Typeahead";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { EmptyState, InlineRow, PageFailure, TightStack } from "../ui/layout";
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
  if (!readable.length) return translate("targetsUnavailable");
  if (readable.some((list) => list.query.isPending)) return translate("waitTargets");
  if (readable.some((list) => !list.query.data || (list.query.isError && !list.query.isFetchNextPageError))) {
    return translate("retryTargets");
  }
  return translate("uploadTargetRequired");
}

/** What the line under a picker says when it offers to add every target. */
export type EveryTargetWords = {
  /** The button that reads the rest of the list and chooses every target in it. */
  add: string;
  /** How many are chosen while the list is not read to its end. */
  chosen: (count: number) => string;
  /** How many are chosen of all there are, once the list is read to its end. */
  chosenOf: (count: number, total: number) => string;
  /** The rest of the list could not be read. */
  failed: string;
};

/**
 * The line under a picker that says how many targets are chosen, of how many once every page is read, and offers to
 * choose every one: the picker opens on the first page only, so a person who picks what it shows would otherwise miss
 * the rest without a word.
 */
function EveryTarget<T>({ targets, toItem, value, words, isDisabled, onChange }: {
  targets: UploadTargets<T>;
  toItem: (target: T) => SearchableItem;
  value: SearchableItem[];
  words: EveryTargetWords;
  isDisabled: boolean;
  onChange: (next: SearchableItem[]) => void;
}) {
  const { query, choices, readByHand } = targets;
  const [adding, setAdding] = useState(false);
  // Whether this attempt has asked for a page: a page that failed before it stays failed until one is read, so only
  // a failure of this attempt's own read ends it.
  const asked = useRef(false);
  // The count takes focus when the button that had it goes away because every target is chosen.
  const count = useRef<HTMLElement>(null);
  const [focusCount, setFocusCount] = useState(false);
  const { hasNextPage, isFetching, isFetchNextPageError, fetchNextPage } = query;
  // Reads page after page while adding, then chooses every target read, keeping what was chosen before.
  useEffect(() => {
    if (!adding || isFetching) return;
    if (isFetchNextPageError && asked.current) {
      setAdding(false);
    } else if (hasNextPage) {
      asked.current = true;
      readByHand(fetchNextPage);
    } else {
      setAdding(false);
      setFocusCount(true);
      const chosen = new Set(value.map(({ id }) => id));
      onChange([...value, ...choices.map(toItem).filter(({ id }) => !chosen.has(id))]);
    }
  }, [adding, hasNextPage, isFetching, isFetchNextPageError, fetchNextPage, readByHand, choices, toItem, value, onChange]);
  const chosenIds = new Set(value.map(({ id }) => id));
  const everyChosen = !hasNextPage && choices.every((choice) => chosenIds.has(toItem(choice).id));
  useEffect(() => {
    if (!focusCount) return;
    setFocusCount(false);
    if (everyChosen) count.current?.focus();
  }, [focusCount, everyChosen]);
  return (
    <TightStack>
      <InlineRow>
        <Text type="supporting" color="secondary" ref={count} tabIndex={-1}>
          {hasNextPage ? words.chosen(value.length) : words.chosenOf(value.length, choices.length)}
        </Text>
        {!everyChosen && (
          <Button label={words.add} variant="secondary" isLoading={adding} isDisabled={isDisabled}
            onClick={() => { asked.current = false; setAdding(true); }} />
        )}
      </InlineRow>
      {isFetchNextPageError && !adding && <Banner status="error" role="alert" title={words.failed} />}
    </TightStack>
  );
}

/** One list of targets with the states it passes through: loading, failed, empty, out of scope. Once the first
 * targets are read, the person picks from a search that asks the server, so every target can be found. */
export function UploadTargetChoices<T>({ access, label, description, subject, emptyTitle, emptyDescription, targets, search,
  toItem, words, everyTarget, value, isDisabled, status, onChange, onAccessChange }: {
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
  /** Offers to choose every target, with a count of those chosen. */
  everyTarget?: EveryTargetWords;
  value: SearchableItem[];
  isDisabled: boolean;
  status: TypeaheadStatus | undefined;
  onChange: (next: SearchableItem[]) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("activity-tokens");
  const { query, choices, outOfScope, readByHand } = targets;
  if (outOfScope) {
    return (
      <PageFailure
        kind="denied"
        announcement="status"
        title={t("cannotRead", { subject })}
        description={t("reloadHint")}
      />
    );
  }
  if (query.isPending) {
    return <RegionSkeleton label={t("loading", { subject })} rows={3} />;
  }
  const retryButton = (
    <Button label={t("retry")} aria-label={t("retryLoading", { subject })} variant="secondary"
      isLoading={query.isFetching && !query.isFetchingNextPage} onClick={() => readByHand(query.refetch)} />
  );
  if (!query.data) {
    return <PageFailure kind="load" title={t("loadFailed", { subject })} action={retryButton} />;
  }
  const refreshError = query.isError && !query.isFetchNextPageError ? (
    <PageFailure kind="load" title={t("loadFailed", { subject })} action={retryButton} />
  ) : null;
  if (!choices.length) {
    return (
      <>
        {refreshError}
        <EmptyState variant="first-use" placement="region" hint={emptyDescription}>{emptyTitle}</EmptyState>
      </>
    );
  }
  return (
    <>
      {refreshError}
      <TightStack>
      <SearchPicker<T> access={access} label={label} labelTooltip={description} isMultiple value={value}
        isDisabled={isDisabled} status={status} search={search} toItem={toItem} words={words} onChange={onChange}
        onAccessError={(failure) => {
          // A search out of scope withdraws the list and what was chosen from it, as the list's own read does.
          targets.withdraw(failure);
          if (isAuthError(failure)) onAccessChange(failure);
        }} />
      {everyTarget && (
        <EveryTarget targets={targets} toItem={toItem} value={value} words={everyTarget} isDisabled={isDisabled}
          onChange={onChange} />
      )}
      </TightStack>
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
