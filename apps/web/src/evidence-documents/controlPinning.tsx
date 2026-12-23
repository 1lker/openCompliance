import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { listControls, type Control } from "../controls/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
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

/** Pages the control choice reads on its own, so its search covers every control of an ordinary register. */
const AUTO_PAGES_MAX = 20;

/** Hands a pin's 401 to the page's session check; every other refusal stays in the drawer. */
export function pinAccessError(onAccessChange?: (error?: ApiError) => void) {
  return (failure: unknown): boolean => {
    if (!(failure instanceof ApiError) || failure.status !== 401) return false;
    onAccessChange?.(failure);
    return true;
  };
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

  const { hasNextPage, isFetchingNextPage, isError, fetchNextPage } = query;
  const loadedPages = query.data?.pages.length ?? 0;
  const readsOn = enabled && hasNextPage && !isError && loadedPages < AUTO_PAGES_MAX;
  useEffect(() => {
    if (readsOn && !isFetchingNextPage) void fetchNextPage();
  }, [readsOn, isFetchingNextPage, fetchNextPage]);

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
    isLoadingAll: readsOn,
    hasNextPage: Boolean(query.hasNextPage) && !readsOn,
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
  isLoadingAll,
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
  /** Later pages are still being read, so a search may not cover every control yet. */
  isLoadingAll: boolean;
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
  const { t } = useTranslation("evidence-connectors");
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
          title={t("evidence.controlsCannotBeRead")}
          description={t("evidence.yourRoleCannotListControlsToPin")}
        />
      )}
      {isLoadError && (
        <PageFailure
          kind="load"
          announcement="status"
          title={t("evidence.couldNotLoadControls")}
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
          searchPlaceholder={t("evidence.searchControls")}
          placeholder={isLoading ? t("evidence.loadingControlsLabel") : t("evidence.chooseControls")}
          emptyText={isLoading || isLoadingAll ? t("evidence.loadingControlsLabel") : t("evidence.noControlsAvailable")}
          isLoading={isLoading || isLoadingAll}
          status={controlsProblem ? { type: "error", message: controlsProblem } : undefined}
          isDisabled={isDisabled}
        />
      )}
      {!isDenied && hasNextPage && (
        <Actions stretchBelow="narrow">
          <Button
            label={t("evidence.loadMoreControls")}
            variant="secondary"
            isDisabled={isDisabled}
            isLoading={isFetchingNextPage}
            onClick={onFetchNextPage}
          />
        </Actions>
      )}
      {(showDateWhenEmpty || selectedIds.length > 0) && (
        <DateField
          label={t("evidence.evidenceDate")}
          utcSuffix={false}
          labelTooltip={t("evidence.theDateOrPeriodEndThisDocument")}
          value={evidenceOn}
          onChange={onEvidenceOnChange}
          status={evidenceOnProblem ? { type: "error", message: evidenceOnProblem } : undefined}
          isDisabled={isDisabled}
        />
      )}
    </>
  );
}
