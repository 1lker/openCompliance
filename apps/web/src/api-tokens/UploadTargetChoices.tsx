import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import type { ComponentProps } from "react";
import { useLayoutEffect, useMemo, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import type { UploadTargetPage } from "./transport";

const LOADING_ROWS = ["first", "second", "third"] as const;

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
};

/**
 * One list the create form offers, as the custom rules are: out of scope (the session changed under the read, or the
 * list is not this member's to read), the targets read before are withdrawn and none is read again.
 */
export function useUploadTargets<T>({ name, access, enabled, read, onWithdrawn, onAccessChange }: {
  name: "evidence-requests" | "controls";
  access: WorkspaceAccess;
  enabled: boolean;
  read: (access: WorkspaceAccess, after: string | null, signal: AbortSignal) => Promise<UploadTargetPage<T>>;
  onWithdrawn: () => void;
  onAccessChange: (error?: ApiError) => void;
}): UploadTargets<T> {
  const queryClient = useQueryClient();
  const key = ["api-token-upload-targets", name, ...sessionScopeKey(access)];
  const [unavailable, setUnavailable] = useState(false);
  const query = useInfiniteQuery({
    queryKey: key,
    queryFn: ({ pageParam, signal }) => read(access, pageParam, bounded(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextAfter,
    enabled: enabled && !unavailable,
  });
  const failure = query.error;
  const outOfScope = unavailable || (failure !== null && isScopeFailure(failure));
  useLayoutEffect(() => {
    if (unavailable || !failure || !isScopeFailure(failure)) return;
    setUnavailable(true);
    onWithdrawn();
    void queryClient.cancelQueries({ queryKey: key, exact: true });
    queryClient.removeQueries({ queryKey: key, exact: true });
    if (failure instanceof ControlScopeError) onAccessChange();
    // key is derived from access, which this drawer's lifetime does not change.
  }, [failure, unavailable]);
  const choices = useMemo(
    () => (outOfScope ? [] : query.data?.pages.flatMap((page) => page.items) ?? []),
    [outOfScope, query.data],
  );
  return { query, choices, outOfScope };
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

export type TargetChoice = { value: string; label: string; description?: string };

/** One list of targets with the states it passes through: loading, failed, empty, out of scope, more to read. */
export function UploadTargetChoices<T>({ label, description, subject, emptyTitle, emptyDescription, loadMoreLabel, targets, choices,
  value, isDisabled, status, onChange }: {
  label: string;
  description: string;
  /** The plural the messages name: "evidence requests". */
  subject: string;
  emptyTitle: string;
  emptyDescription: string;
  loadMoreLabel: string;
  targets: UploadTargets<T>;
  choices: TargetChoice[];
  value: string[];
  isDisabled: boolean;
  status: ComponentProps<typeof CheckboxList>["status"];
  onChange: (next: string[]) => void;
}) {
  const { query, outOfScope } = targets;
  if (outOfScope) {
    return <Banner status="warning" role="status" title={`The ${subject} cannot be read.`}
      description="Reload the page to read them again." />;
  }
  if (query.isPending) {
    return (
      <VStack gap={2} role="status" aria-label={`Loading ${subject}`}>
        {LOADING_ROWS.map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
      </VStack>
    );
  }
  const retryButton = (
    <Button label="Retry" aria-label={`Retry loading ${subject}`} variant="secondary"
      isLoading={query.isFetching && !query.isFetchingNextPage} onClick={() => void query.refetch()} />
  );
  if (!query.data) {
    return <Banner status="error" role="alert" title={`Could not load the ${subject}.`} endContent={retryButton} />;
  }
  const refreshError = query.isError && !query.isFetchNextPageError ? (
    <Banner status="error" role="alert" title={`Could not load the ${subject}.`} endContent={retryButton} />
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
      <CheckboxList label={label} description={description} value={value} isDisabled={isDisabled} status={status}
        onChange={onChange}>
        {choices.map((choice) => (
          // Nodes, not bare strings: CheckboxListItem truncates string labels and descriptions to one line,
          // and two waiting requests for the same control need distinct accessible names.
          <CheckboxListItem
            key={choice.value}
            value={choice.value}
            align="first-line"
            label={(
              <>
                <Text as="span" dir="auto">{choice.label}</Text>
                {choice.description && <VisuallyHidden> — {choice.description}</VisuallyHidden>}
              </>
            )}
            description={choice.description ? <Text type="supporting" dir="auto">{choice.description}</Text> : undefined}
          />
        ))}
      </CheckboxList>
      {query.isFetchNextPageError && (
        <Banner status="error" role="alert" title={`Could not load more ${subject}.`}
          endContent={<Button label="Retry" aria-label={`Retry loading more ${subject}`} variant="secondary"
            isLoading={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()} />} />
      )}
      {query.hasNextPage && !query.isFetchNextPageError && (
        <Button label={loadMoreLabel} variant="ghost" isLoading={query.isFetchingNextPage}
          onClick={() => void query.fetchNextPage()} />
      )}
    </>
  );
}
