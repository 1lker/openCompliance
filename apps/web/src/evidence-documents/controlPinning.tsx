import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { useInfiniteQuery, type QueryClient } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { listControls, type Control } from "../controls/transport";
import { invalidateControlData } from "../controls/useControlRegister";
import { retentionKeys } from "../evidence-retention/queries";
import { viewPaths } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { Actions, PageFailure } from "../ui/layout";
import { CHANGE_CONTROL_REQUIRES, changesControl, meets } from "../workspace-session/capabilities";

export function canPinDocumentToControl(access?: WorkspaceAccess): boolean {
  return Boolean(access && access.workspaceId !== "demo" && meets(access, CHANGE_CONTROL_REQUIRES));
}

export function todayUtcIso(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

export function pinControlHref(controlId: string): string {
  return `${viewPaths.controls}/${encodeURIComponent(controlId)}`;
}

export function pinFailureMessage(failure: unknown, controlTitle: string, afterUpload: boolean): string {
  const prefix = afterUpload ? "The document was uploaded, but " : "";
  const code = apiErrorCode(failure);
  if (code === "revision_changed") {
    return `${prefix}${controlTitle} changed. Retry to pin to the current revision.`;
  }
  if (code === "evidence_tombstoned") {
    return "This document version was deleted under retention and cannot be pinned.";
  }
  if (code === "not_found") {
    return `${prefix}${controlTitle} is no longer available.`;
  }
  if (failure instanceof ApiError && failure.status === 403) {
    return `${prefix}your role cannot pin evidence to ${controlTitle}.`;
  }
  return `${prefix}pinning to ${controlTitle} failed. Try again.`;
}

export function invalidateAfterDocumentPin(
  queryClient: QueryClient,
  access: WorkspaceAccess,
  documentId: string,
  version: number,
) {
  invalidateControlData(queryClient, access);
  void queryClient.invalidateQueries({
    queryKey: retentionKeys.recordStatus(access, "uploaded_documents", `${documentId}:v${version}`),
  });
  void queryClient.invalidateQueries({
    queryKey: ["workspace-activity", ...sessionScopeKey(access)],
  });
}

export function usePinControlChoices(
  access: WorkspaceAccess,
  enabled: boolean,
  onUnauthorized?: (error: ApiError) => void,
) {
  const query = useInfiniteQuery({
    queryKey: ["document-pin-controls", ...sessionScopeKey(access)],
    queryFn: ({ pageParam, signal }) => listControls(access, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled,
  });

  useEffect(() => {
    if (query.error instanceof ApiError && query.error.status === 401) {
      onUnauthorized?.(query.error);
    }
  }, [query.error, onUnauthorized]);

  const controls = useMemo<Control[]>(() => {
    const pages = query.data?.pages ?? [];
    const seen = new Set<string>();
    const items: Control[] = [];
    for (const page of pages) {
      for (const control of page.controls) {
        if (seen.has(control.id) || !changesControl(access, control)) continue;
        seen.add(control.id);
        items.push(control);
      }
    }
    return items;
  }, [access, query.data]);

  const isDenied = query.error instanceof ApiError && query.error.status === 403;
  const isLoadError = query.isError && !isDenied && !(query.error instanceof ApiError && query.error.status === 401);

  return {
    controls,
    isLoading: enabled && query.isPending,
    isDenied,
    isLoadError,
    hasNextPage: Boolean(query.hasNextPage),
    isFetchingNextPage: query.isFetchingNextPage,
    fetchNextPage: query.fetchNextPage,
    refetch: query.refetch,
  };
}

/**
 * Shared control selector and evidence date fields for pinning a document version to controls
 * directly from Upload document or Document peek. Returns fragment children for `FormLayout`.
 */
export function ControlPinFields({
  label,
  isOptional = false,
  controls,
  isLoading,
  isDenied,
  isLoadError,
  hasNextPage,
  isFetchingNextPage,
  onOpenMenu,
  onFetchNextPage,
  onRetryLoad,
  selectedIds,
  onSelectIds,
  evidenceOn,
  onEvidenceOnChange,
  controlsProblem,
  evidenceOnProblem,
  showDateWhenEmpty = false,
  isDisabled = false,
}: {
  label: string;
  isOptional?: boolean;
  controls: readonly Control[];
  isLoading: boolean;
  isDenied: boolean;
  isLoadError: boolean;
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  onOpenMenu?: () => void;
  onFetchNextPage: () => void;
  onRetryLoad: () => void;
  selectedIds: string[];
  onSelectIds: (ids: string[]) => void;
  evidenceOn: ISODateString | undefined;
  onEvidenceOnChange: (date: ISODateString | undefined) => void;
  controlsProblem?: string | null;
  evidenceOnProblem?: string | null;
  showDateWhenEmpty?: boolean;
  isDisabled?: boolean;
}) {
  const options = controls.map((control) => ({
    value: control.id,
    label: control.title,
  }));

  return (
    <>
      {isDenied && (
        <PageFailure
          kind="denied"
          announcement="status"
          title="Controls cannot be read"
          description="Your role cannot list controls to pin this document."
        />
      )}
      {isLoadError && (
        <PageFailure
          kind="load"
          announcement="status"
          title="Could not load controls"
          onRetry={onRetryLoad}
        />
      )}
      {!isDenied && (
        <MultiSelector
          label={label}
          isOptional={isOptional}
          value={selectedIds}
          onChange={onSelectIds}
          onOpenChange={(open) => {
            if (open) onOpenMenu?.();
          }}
          options={options}
          triggerDisplay="labels"
          hasSearch
          hasClear
          searchPlaceholder="Search controls"
          placeholder={isLoading ? "Loading controls" : "Choose controls"}
          emptyText={isLoading ? "Loading controls" : "No controls available."}
          isLoading={isLoading}
          status={controlsProblem ? { type: "error", message: controlsProblem } : undefined}
          isDisabled={isDisabled}
        />
      )}
      {!isDenied && hasNextPage && (
        <Actions stretchBelow="narrow">
          <Button
            label="Load more controls"
            variant="secondary"
            isDisabled={isDisabled}
            isLoading={isFetchingNextPage}
            onClick={onFetchNextPage}
          />
        </Actions>
      )}
      {(showDateWhenEmpty || selectedIds.length > 0) && (
        <DateField
          label="Evidence date"
          description="The date or period end this document is evidence for."
          value={evidenceOn}
          onChange={onEvidenceOnChange}
          status={evidenceOnProblem ? { type: "error", message: evidenceOnProblem } : undefined}
          isDisabled={isDisabled}
        />
      )}
    </>
  );
}
