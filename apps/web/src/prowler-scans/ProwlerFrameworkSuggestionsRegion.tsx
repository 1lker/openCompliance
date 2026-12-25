import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import type { Control } from "../controls/transport";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  FilterBar,
  InlineFacts,
  ItemLines,
  MachineText,
  PageFailure,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { CHANGE_CONTROL_REQUIRES, meets, reachesSection } from "../workspace-session/capabilities";
import {
  frameworkDisplayName,
  isSuggestionFramework,
  isSuggestionStatus,
  isSuggestionsAuthFailure,
  ProwlerSuggestionsScopeError,
  suggestionFrameworkOptions,
  suggestionStatusOptions,
  type FrameworkTagKind,
  type ProwlerFrameworkSuggestion,
  type ProwlerFrameworkSuggestionCounts,
  type ProwlerSuggestionStatus,
  type SuggestionFilters,
} from "./prowlerSuggestionsTransport";
import {
  ProwlerSuggestionDecisionDialog,
  type SuggestionDialogTarget,
} from "./ProwlerSuggestionDecisionDialog";
import { useProwlerFrameworkSuggestions } from "./useProwlerFrameworkSuggestions";
import { TextLink } from "../ui/layout/TextLink";

export type ProwlerFrameworkSuggestionsRegionProps = {
  access: WorkspaceAccess;
  scanId: string;
  counts?: ProwlerFrameworkSuggestionCounts;
  search?: string;
  onNavigateSearch?: (search: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
  onDecisionRecorded?: () => void;
};

const ROW_CHECK_LIMIT = 5;

const COLUMN_WIDTHS = {
  requirement: proportional(2.0, { minWidth: 0 }),
  checks: proportional(2.5, { minWidth: 0 }),
  status: proportional(1.8, { minWidth: 0 }),
  actions: pixel(184),
  narrowRequirement: proportional(1, { minWidth: 0 }),
  narrowActions: pixel(52),
} as const;

function SuggestionStatusText({ status }: { status: ProwlerSuggestionStatus }) {
  switch (status) {
    case "pending":
      return <LifecycleText kind="prowler_suggestion" state="pending" />;
    case "confirmed":
      return <LifecycleText kind="prowler_suggestion" state="confirmed" />;
    case "dismissed":
      return <LifecycleText kind="prowler_suggestion" state="dismissed" />;
  }
}

function SuggestionChecksCell({ checkIds }: { checkIds: readonly string[] }) {
  const { t } = useTranslation("security-operations");
  const shown = checkIds.slice(0, ROW_CHECK_LIMIT);
  const remaining = checkIds.length - shown.length;
  return (
    <TightStack>
      {shown.map((checkId) => (
        <MachineText key={checkId}>
          <BreakAtSeparators value={checkId} />
        </MachineText>
      ))}
      {remaining > 0 && (
        <Text type="supporting" color="secondary">
          {t("prowler.suggestions.moreChecks", { count: remaining, value: formatInlineCount(remaining) })}
        </Text>
      )}
    </TightStack>
  );
}

function NarrowChecksSummary({ checkIds }: { checkIds: readonly string[] }) {
  const { t } = useTranslation("security-operations");
  const first = checkIds[0];
  if (!first) return null;
  const extra = checkIds.length - 1;
  return (
    <MachineText type="supporting" color="secondary">
      <BreakAtSeparators value={first} />
      {extra > 0 ? t("prowler.more", { value: formatInlineCount(extra) }) : ""}
    </MachineText>
  );
}

function countsMetaText(counts: ProwlerFrameworkSuggestionCounts | undefined): string | undefined {
  if (!counts) return undefined;
  if (counts.total === 0) return translate("prowler.suggestions.count", { count: 0, value: formatInlineCount(0) });
  return translate("prowler.suggestions.summary", {
    pending: formatInlineCount(counts.pending),
    confirmed: formatInlineCount(counts.confirmed),
    dismissed: formatInlineCount(counts.dismissed),
  });
}

function filterCountText(count: number, pageNumber: number, hasMore: boolean): string {
  const value = formatInlineCount(count);
  return pageNumber > 1 || hasMore
    ? translate("prowler.suggestions.page", { page: formatInlineCount(pageNumber), count, value })
    : translate("prowler.suggestions.count", { count, value });
}

function parseSearchFilters(search: string | undefined): SuggestionFilters {
  if (!search) return {};
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const framework = params.get("framework");
  const status = params.get("suggestionStatus");
  return {
    framework: isSuggestionFramework(framework) ? framework : undefined,
    status: isSuggestionStatus(status) ? status : undefined,
  };
}

function parseSearchAfter(search: string | undefined): string | null {
  if (!search) return null;
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const raw = params.get("suggestionsAfter")?.trim();
  return raw && raw.length > 0 ? raw : null;
}

function buildUpdatedSearch(
  scanId: string,
  search: string,
  nextFilters: SuggestionFilters,
  nextAfter: string | null,
): string {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  params.set("view", "prowler-scans");
  params.set("scan", scanId);
  if (nextFilters.framework) params.set("framework", nextFilters.framework);
  else params.delete("framework");
  if (nextFilters.status) params.set("suggestionStatus", nextFilters.status);
  else params.delete("suggestionStatus");
  if (nextAfter) params.set("suggestionsAfter", nextAfter);
  else params.delete("suggestionsAfter");
  return `?${params}`;
}

/**
 * Framework suggestions region on `/prowler-scans/:id` (`Region` inside `Page type="record"`):
 * one row per matched framework requirement with its framework mark, Prowler checks, decision
 * state, linked control, and confirm/dismiss actions gated to `program_management:workspace`
 * on pending rows only.
 */
export function ProwlerFrameworkSuggestionsRegion({
  access,
  scanId,
  counts,
  search,
  onNavigateSearch,
  onAccessChange,
  onDecisionRecorded,
}: ProwlerFrameworkSuggestionsRegionProps) {
  const { t } = useTranslation("security-operations");
  const toast = useActionToast();
  const toastFrame = useRef<number | null>(null);
  const urlSynced = search !== undefined && onNavigateSearch !== undefined;
  const [localFilters, setLocalFilters] = useState<SuggestionFilters>({});
  const [localAfter, setLocalAfter] = useState<string | null>(null);
  const [dialogTarget, setDialogTarget] = useState<SuggestionDialogTarget | null>(null);

  useEffect(() => () => {
    if (toastFrame.current !== null) window.cancelAnimationFrame(toastFrame.current);
  }, []);

  const filters = useMemo<SuggestionFilters>(
    () => (urlSynced ? parseSearchFilters(search) : localFilters),
    [localFilters, search, urlSynced],
  );
  const suggestionsAfter = useMemo<string | null>(
    () => (urlSynced ? parseSearchAfter(search) : localAfter),
    [localAfter, search, urlSynced],
  );

  const canDecide = reachesSection(access, "decideProwlerSuggestions");
  const canViewControls = meets(access, CHANGE_CONTROL_REQUIRES);

  const updateAfter = useCallback((nextAfter: string | null) => {
    if (search !== undefined && onNavigateSearch !== undefined) {
      onNavigateSearch(buildUpdatedSearch(scanId, search, filters, nextAfter), { replace: true });
    } else {
      setLocalAfter(nextAfter);
    }
  }, [filters, onNavigateSearch, scanId, search]);

  const suggestions = useProwlerFrameworkSuggestions({
    access,
    scanId,
    filters,
    after: suggestionsAfter,
    onAfterChange: updateAfter,
    onAccessChange,
    onDecisionRecorded,
  });

  const { decideMutation } = suggestions;

  function showToastAfterDialogClose(show: () => void) {
    if (toastFrame.current !== null) window.cancelAnimationFrame(toastFrame.current);
    toastFrame.current = window.requestAnimationFrame(() => {
      toastFrame.current = null;
      show();
    });
  }

  function updateFilters(patch: Partial<SuggestionFilters>) {
    const next: SuggestionFilters = {
      framework: "framework" in patch ? patch.framework : filters.framework,
      status: "status" in patch ? patch.status : filters.status,
    };
    if (search !== undefined && onNavigateSearch !== undefined) {
      onNavigateSearch(buildUpdatedSearch(scanId, search, next, null), { replace: true });
    } else {
      setLocalFilters(next);
      setLocalAfter(null);
    }
  }

  function clearFilters() {
    updateFilters({ framework: undefined, status: undefined });
  }

  function openDialog(target: SuggestionDialogTarget) {
    toast.clearFailures();
    decideMutation.reset();
    setDialogTarget(target);
  }

  function closeDialog() {
    if (decideMutation.isPending) return;
    decideMutation.reset();
    setDialogTarget(null);
  }

  function handleConfirm(suggestion: ProwlerFrameworkSuggestion, control: Control) {
    decideMutation.mutate(
      { suggestion, action: "confirm", control },
      {
        onSuccess: (updated) => {
          setDialogTarget(null);
          const frameworkName = frameworkDisplayName(updated.framework);
          const href = canViewControls && updated.confirmedControlId
            ? controlRecordHref(updated.confirmedControlId, {
              revision: updated.confirmedControlRevision ?? undefined,
            })
            : undefined;
          showToastAfterDialogClose(() => {
            toast.done(
              t("prowler.suggestions.confirmedToast", {
                framework: frameworkName,
                requirement: updated.suggestedRequirementIdentifier,
                control: control.title,
              }),
              href ? { href } : undefined,
            );
          });
        },
        onError: (error) => {
          if (isSuggestionsAuthFailure(error) || error instanceof ProwlerSuggestionsScopeError) {
            setDialogTarget(null);
          }
        },
      },
    );
  }

  function handleDismiss(suggestion: ProwlerFrameworkSuggestion) {
    decideMutation.mutate(
      { suggestion, action: "dismiss" },
      {
        onSuccess: (updated) => {
          setDialogTarget(null);
          const frameworkName = frameworkDisplayName(updated.framework);
          showToastAfterDialogClose(() => {
            toast.done(t("prowler.suggestions.dismissedToast", {
              framework: frameworkName,
              requirement: updated.suggestedRequirementIdentifier,
            }));
          });
        },
        onError: (error) => {
          if (isSuggestionsAuthFailure(error) || error instanceof ProwlerSuggestionsScopeError) {
            setDialogTarget(null);
          }
        },
      },
    );
  }

  const hasFilters = Boolean(filters.framework || filters.status);
  const rows = suggestions.state.kind === "ready" || suggestions.state.kind === "empty"
    ? suggestions.state.page.suggestions
    : suggestions.state.kind === "error" && suggestions.state.page
      ? suggestions.state.page.suggestions
      : [];

  const linkedControlNode = (suggestion: ProwlerFrameworkSuggestion) => {
    if (suggestion.status !== "confirmed" || !suggestion.confirmedControlId) return null;
    const label = suggestions.knownControlTitles[suggestion.confirmedControlId]
      ?? t("prowler.suggestions.controlId", { id: suggestion.confirmedControlId });
    if (!canViewControls) {
      return <Text type="supporting" color="secondary">{label}</Text>;
    }
    return (
      <TextLink
        href={controlRecordHref(suggestion.confirmedControlId, {
          revision: suggestion.confirmedControlRevision ?? undefined,
        })}
      >
        {label}
      </TextLink>
    );
  };

  const requirementCell = (suggestion: ProwlerFrameworkSuggestion) => {
    const frameworkName = frameworkDisplayName(suggestion.framework);
    const sourceDiffers = suggestion.sourceRequirementCode.trim().toUpperCase()
      !== suggestion.suggestedRequirementIdentifier.trim().toUpperCase();
    return (
      <Mark kind="framework" id={suggestion.suggestedPackFramework}>
        <ItemLines
          lead={t("prowler.requirementLabel", { framework: frameworkName, requirement: suggestion.suggestedRequirementIdentifier })}
          supporting={(
            <InlineFacts
              items={[
                t("prowler.suggestions.edition", { edition: suggestion.suggestedPackEdition }),
                sourceDiffers ? t("prowler.suggestions.tag", { code: suggestion.sourceRequirementCode }) : undefined,
              ]}
            />
          )}
        />
      </Mark>
    );
  };

  const statusCell = (suggestion: ProwlerFrameworkSuggestion) => {
    const controlLink = linkedControlNode(suggestion);
    const detailItems = [
      controlLink,
      suggestion.status === "confirmed" && suggestion.confirmedControlRevision !== null
        ? t("prowler.suggestions.revision", { value: formatInlineCount(suggestion.confirmedControlRevision) })
        : undefined,
      suggestion.decidedAt ? <DateText key="decidedAt" value={suggestion.decidedAt} /> : undefined,
    ].filter(Boolean);

    return (
      <TightStack>
        <SuggestionStatusText status={suggestion.status} />
        {detailItems.length > 0 && <InlineFacts items={detailItems} />}
      </TightStack>
    );
  };

  const desktopActionCell = (suggestion: ProwlerFrameworkSuggestion) => {
    if (!canDecide || suggestion.status !== "pending") return null;
    const frameworkName = frameworkDisplayName(suggestion.framework);
    const target = { framework: frameworkName, requirement: suggestion.suggestedRequirementIdentifier };
    return (
      <Actions align="end">
        <Button
          label={t("prowler.suggestions.confirm")}
          aria-label={t("prowler.suggestions.confirmLabel", target)}
          variant="ghost"
          isDisabled={decideMutation.isPending}
          onClick={() => openDialog({ mode: "confirm", suggestion })}
        />
        <MoreMenu
          label={t("prowler.suggestions.moreActions", target)}
          alignment="end"
          isDisabled={decideMutation.isPending}
          items={[
            {
              label: t("prowler.suggestions.dismiss"),
              variant: "destructive",
              onClick: () => openDialog({ mode: "dismiss", suggestion }),
            },
          ]}
        />
      </Actions>
    );
  };

  const narrowActionCell = (suggestion: ProwlerFrameworkSuggestion) => {
    if (!canDecide || suggestion.status !== "pending") return null;
    const frameworkName = frameworkDisplayName(suggestion.framework);
    const target = { framework: frameworkName, requirement: suggestion.suggestedRequirementIdentifier };
    return (
      <MoreMenu
        label={t("prowler.suggestions.actions", target)}
        alignment="end"
        isDisabled={decideMutation.isPending}
        items={[
          {
            label: t("prowler.suggestions.confirmToControl"),
            onClick: () => openDialog({ mode: "confirm", suggestion }),
          },
          {
            label: t("prowler.suggestions.dismiss"),
            variant: "destructive",
            onClick: () => openDialog({ mode: "dismiss", suggestion }),
          },
        ]}
      />
    );
  };

  const narrowRequirementCell = (suggestion: ProwlerFrameworkSuggestion) => {
    const frameworkName = frameworkDisplayName(suggestion.framework);
    const controlLink = linkedControlNode(suggestion);
    return (
      <TightStack>
        <Mark kind="framework" id={suggestion.suggestedPackFramework}>
          <Text weight="semibold">
            {t("prowler.requirementLabel", { framework: frameworkName, requirement: suggestion.suggestedRequirementIdentifier })}
          </Text>
        </Mark>
        <InlineFacts
          items={[
            t("prowler.suggestions.edition", { edition: suggestion.suggestedPackEdition }),
            <NarrowChecksSummary key="checks" checkIds={suggestion.prowlerCheckIds} />,
          ]}
        />
        <InlineFacts
          tone="body"
          items={[
            <SuggestionStatusText key="status" status={suggestion.status} />,
            controlLink,
            suggestion.decidedAt ? <DateText key="decidedAt" value={suggestion.decidedAt} /> : undefined,
          ]}
        />
      </TightStack>
    );
  };

  const desktopColumns: TableColumn<ProwlerFrameworkSuggestion>[] = [
    {
      key: "requirement",
      header: t("prowler.requirement"),
      width: COLUMN_WIDTHS.requirement,
      renderCell: requirementCell,
    },
    {
      key: "checks",
      header: t("prowler.prowlerChecks"),
      width: COLUMN_WIDTHS.checks,
      renderCell: (suggestion) => <SuggestionChecksCell checkIds={suggestion.prowlerCheckIds} />,
    },
    {
      key: "status",
      header: t("prowler.suggestions.decision"),
      width: COLUMN_WIDTHS.status,
      renderCell: statusCell,
    },
    ...(canDecide
      ? [{
        key: "actions",
        header: t("prowler.actions"),
        width: COLUMN_WIDTHS.actions,
        align: "end" as const,
        renderCell: desktopActionCell,
      }]
      : []),
  ];

  const narrowColumns: TableColumn<ProwlerFrameworkSuggestion>[] = [
    {
      key: "requirement",
      header: t("prowler.requirement"),
      width: COLUMN_WIDTHS.narrowRequirement,
      renderCell: narrowRequirementCell,
    },
    ...(canDecide
      ? [{
        key: "actions",
        header: <VisuallyHidden>{t("prowler.actions")}</VisuallyHidden>,
        width: COLUMN_WIDTHS.narrowActions,
        align: "end" as const,
        renderCell: narrowActionCell,
      }]
      : []),
  ];

  const showEmptyWithoutFilters = suggestions.state.kind === "empty" && !hasFilters && suggestions.pageNumber === 1;
  const showTable = suggestions.state.kind === "ready"
    || (suggestions.state.kind === "empty" && (hasFilters || suggestions.pageNumber > 1))
    || (suggestions.state.kind === "error" && Boolean(suggestions.state.page));

  const showPagination = suggestions.pageNumber > 1 || suggestions.hasMore;

  const emptyState = hasFilters ? (
    <OcEmptyState variant="no-results"
      hint={t("prowler.suggestions.clearHint")}
      action={<Button label={t("prowler.clearFilters")} variant="secondary" onClick={clearFilters} />}>
      {t("prowler.suggestions.noMatches")}
    </OcEmptyState>
  ) : (
    <EmptyState
      title={t("prowler.suggestions.empty")}
      headingLevel={3}
      isCompact
      description={t("prowler.suggestions.none")}
    />
  );

  return (
    <Region
      title={t("prowler.suggestions.title")}
      headingId="prowler-framework-suggestions-heading"
      meta={countsMetaText(counts)}
      description={t("prowler.suggestions.description")}
      aria-busy={suggestions.state.kind === "loading" || suggestions.isFetching || undefined}
    >
      {suggestions.state.kind === "denied" && (
        <PageFailure
          kind="denied"
          headingLevel={3}
          title={t("prowler.suggestions.unavailable")}
          description={t("prowler.suggestions.denied")}
        />
      )}

      {suggestions.state.kind === "unauthorized" && (
        <PageFailure
          kind="denied"
          headingLevel={3}
          title={t("prowler.suggestions.unavailable")}
          description={t("prowler.accessChanged")}
          action={<Button label={t("prowler.recheckAccess")} variant="secondary" onClick={() => onAccessChange()} />}
        />
      )}

      {suggestions.state.kind === "not_found" && (
        <PageFailure
          kind="load"
          headingLevel={3}
          title={t("prowler.suggestions.notFound")}
          description={t("prowler.suggestions.missing")}
        />
      )}

      {suggestions.state.kind === "unavailable" && (
        <PageFailure
          kind="denied"
          headingLevel={3}
          title={t("prowler.suggestions.unavailable")}
          description={t("prowler.suggestions.unverified")}
          action={<Button label={t("prowler.recheckAccess")} variant="secondary" onClick={() => onAccessChange()} />}
        />
      )}

      {suggestions.state.kind === "error" && !suggestions.state.page && (
        <PageFailure
          kind="load"
          title={t("prowler.suggestions.loadFailed")}
          onRetry={suggestions.retry}
        />
      )}

      {suggestions.state.kind === "loading" && (
        <RegionSkeleton label={t("prowler.suggestions.loading")} rows={3} />
      )}

      {showEmptyWithoutFilters && emptyState}

      {showTable && (
        <>
          <FilterBar
            label={t("prowler.suggestions.filter")}
            count={filterCountText(rows.length, suggestions.pageNumber, suggestions.hasMore)}
          >
            <Selector
              label={t("prowler.suggestions.framework")}
              isLabelHidden
              options={suggestionFrameworkOptions()}
              value={filters.framework ?? null}
              placeholder={t("prowler.suggestions.allFrameworks")}
              hasClear
              isOptional
              onChange={(value) => updateFilters({
                framework: isSuggestionFramework(value ?? null) ? (value as FrameworkTagKind) : undefined,
              })}
            />
            <Selector
              label={t("prowler.suggestions.status")}
              isLabelHidden
              options={suggestionStatusOptions()}
              value={filters.status ?? null}
              placeholder={t("prowler.suggestions.allStatuses")}
              hasClear
              isOptional
              onChange={(value) => updateFilters({
                status: isSuggestionStatus(value ?? null) ? (value as ProwlerSuggestionStatus) : undefined,
              })}
            />
          </FilterBar>

          {suggestions.state.kind === "error" && suggestions.state.page && (
            <PageFailure
              kind="refresh"
              announcement="alert"
              title={suggestions.pageNumber === 1
                ? t("prowler.suggestions.refreshFailed")
                : t("prowler.suggestions.nextFailed")}
              description={t("prowler.suggestions.stale")}
              onRetry={suggestions.retry}
            />
          )}

          <RegisterTable
            kind="records"
            aria-labelledby="prowler-framework-suggestions-heading"
            aria-busy={suggestions.isFetching || undefined}
            data={rows}
            idKey="id"
            columns={desktopColumns}
            narrowColumns={narrowColumns}
            verticalAlign="top"
            emptyState={emptyState}
            pagination={showPagination ? (
              <Pager
                label={t("prowler.suggestions.pages")}
                page={suggestions.pageNumber}
                pageSize={REGISTER_PAGE_SIZE}
                itemCount={rows.length}
                hasMore={suggestions.hasMore}
                isDisabled={!suggestions.settled}
                onChange={suggestions.goTo}
              />
            ) : undefined}
          />
        </>
      )}

      <OverlayPresence value={dialogTarget}>
        {(activeTarget) => (
          <ProwlerSuggestionDecisionDialog
            access={access}
            target={activeTarget}
            isSubmitting={decideMutation.isPending}
            error={decideMutation.isError ? decideMutation.error : undefined}
            onClearError={() => decideMutation.reset()}
            onAccessChange={onAccessChange}
            onClose={closeDialog}
            onConfirm={handleConfirm}
            onDismiss={handleDismiss}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
