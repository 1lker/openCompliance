import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import type { Control } from "../controls/transport";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  FilterBar,
  InlineFacts,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import { CHANGE_CONTROL_REQUIRES, meets, reachesSection } from "../workspace-session/capabilities";
import {
  frameworkDisplayName,
  isSuggestionFramework,
  isSuggestionStatus,
  isSuggestionsAuthFailure,
  ProwlerSuggestionsScopeError,
  SUGGESTION_FRAMEWORK_OPTIONS,
  SUGGESTION_STATUS_OPTIONS,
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
      return <StatusMark form="progress" label="Pending review" />;
    case "confirmed":
      return <StatusMark form="done" label="Confirmed" />;
    case "dismissed":
      return <LifecycleText kind="record" state="dismissed" />;
  }
}

function SuggestionChecksCell({ checkIds }: { checkIds: readonly string[] }) {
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
          +{remaining} more {remaining === 1 ? "check" : "checks"}
        </Text>
      )}
    </TightStack>
  );
}

function NarrowChecksSummary({ checkIds }: { checkIds: readonly string[] }) {
  const first = checkIds[0];
  if (!first) return null;
  const extra = checkIds.length - 1;
  return (
    <MachineText type="supporting" color="secondary">
      <BreakAtSeparators value={first} />
      {extra > 0 ? ` (+${extra} more)` : ""}
    </MachineText>
  );
}

function countsMetaText(counts: ProwlerFrameworkSuggestionCounts | undefined): string | undefined {
  if (!counts) return undefined;
  if (counts.total === 0) return "0 suggestions";
  return `${counts.pending} pending · ${counts.confirmed} confirmed · ${counts.dismissed} dismissed`;
}

function filterCountText(count: number, pageNumber: number, hasMore: boolean): string {
  const noun = count === 1 ? "suggestion" : "suggestions";
  if (pageNumber > 1 || hasMore) return `Page ${pageNumber} · ${count} ${noun}`;
  return `${count} ${noun}`;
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
              `${frameworkName} ${updated.suggestedRequirementIdentifier} confirmed to ${control.title}.`,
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
            toast.done(`${frameworkName} ${updated.suggestedRequirementIdentifier} dismissed.`);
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
      ?? `Control ${suggestion.confirmedControlId}`;
    if (!canViewControls) {
      return <Text type="supporting" color="secondary">{label}</Text>;
    }
    return (
      <Link
        href={controlRecordHref(suggestion.confirmedControlId, {
          revision: suggestion.confirmedControlRevision ?? undefined,
        })}
        hasUnderline
      >
        {label}
      </Link>
    );
  };

  const requirementCell = (suggestion: ProwlerFrameworkSuggestion) => {
    const frameworkName = frameworkDisplayName(suggestion.framework);
    const sourceDiffers = suggestion.sourceRequirementCode.trim().toUpperCase()
      !== suggestion.suggestedRequirementIdentifier.trim().toUpperCase();
    return (
      <Mark kind="framework" id={suggestion.suggestedPackFramework}>
        <ItemLines
          lead={`${frameworkName} · ${suggestion.suggestedRequirementIdentifier}`}
          supporting={(
            <InlineFacts
              items={[
                `${suggestion.suggestedPackEdition} edition`,
                sourceDiffers ? `Tag ${suggestion.sourceRequirementCode}` : undefined,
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
        ? `Revision ${suggestion.confirmedControlRevision}`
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
    const targetName = `${frameworkName} ${suggestion.suggestedRequirementIdentifier}`;
    return (
      <Actions align="end">
        <Button
          label="Confirm"
          aria-label={`Confirm ${targetName}`}
          variant="ghost"
          isDisabled={decideMutation.isPending}
          onClick={() => openDialog({ mode: "confirm", suggestion })}
        />
        <MoreMenu
          label={`More actions for ${targetName}`}
          alignment="end"
          isDisabled={decideMutation.isPending}
          items={[
            {
              label: "Dismiss",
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
    const targetName = `${frameworkName} ${suggestion.suggestedRequirementIdentifier}`;
    return (
      <MoreMenu
        label={`Actions for ${targetName}`}
        alignment="end"
        isDisabled={decideMutation.isPending}
        items={[
          {
            label: "Confirm to control",
            onClick: () => openDialog({ mode: "confirm", suggestion }),
          },
          {
            label: "Dismiss",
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
            {frameworkName} · {suggestion.suggestedRequirementIdentifier}
          </Text>
        </Mark>
        <InlineFacts
          items={[
            `${suggestion.suggestedPackEdition} edition`,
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
      header: "Requirement",
      width: COLUMN_WIDTHS.requirement,
      renderCell: requirementCell,
    },
    {
      key: "checks",
      header: "Prowler checks",
      width: COLUMN_WIDTHS.checks,
      renderCell: (suggestion) => <SuggestionChecksCell checkIds={suggestion.prowlerCheckIds} />,
    },
    {
      key: "status",
      header: "Decision",
      width: COLUMN_WIDTHS.status,
      renderCell: statusCell,
    },
    ...(canDecide
      ? [{
        key: "actions",
        header: "Actions",
        width: COLUMN_WIDTHS.actions,
        align: "end" as const,
        renderCell: desktopActionCell,
      }]
      : []),
  ];

  const narrowColumns: TableColumn<ProwlerFrameworkSuggestion>[] = [
    {
      key: "requirement",
      header: "Requirement",
      width: COLUMN_WIDTHS.narrowRequirement,
      renderCell: narrowRequirementCell,
    },
    ...(canDecide
      ? [{
        key: "actions",
        header: "",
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
    <EmptyState
      title="No framework suggestions match these filters"
      headingLevel={3}
      isCompact
      description="Clear the framework or status filter to see every suggestion extracted from this scan."
      actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
    />
  ) : (
    <EmptyState
      title="No framework suggestions in this scan"
      headingLevel={3}
      isCompact
      description="This Prowler report had no SOC 2, ISO 27001, or GDPR compliance tags matching shipped framework packs."
    />
  );

  return (
    <Region
      title="Framework suggestions"
      headingId="prowler-framework-suggestions-heading"
      meta={countsMetaText(counts)}
      description="Prowler compliance tags matched to shipped framework packs remain suggestions until explicitly confirmed to a control or dismissed."
      aria-busy={suggestions.state.kind === "loading" || suggestions.isFetching || undefined}
    >
      {suggestions.state.kind === "denied" && (
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={3}>Framework suggestions unavailable</Heading>}
          description="Your role is not permitted to view framework suggestions for this Prowler scan."
        />
      )}

      {suggestions.state.kind === "unauthorized" && (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={3}>Sign-in required</Heading>}
          description="Your session expired. Sign in again to view framework suggestions for this scan."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      )}

      {suggestions.state.kind === "not_found" && (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={3}>Framework suggestions not found</Heading>}
          description="This scan import could not be found in the current workspace."
        />
      )}

      {suggestions.state.kind === "unavailable" && (
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={3}>Framework suggestions unavailable</Heading>}
          description="The framework suggestions response could not be verified for this workspace."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      )}

      {suggestions.state.kind === "error" && !suggestions.state.page && (
        <Banner
          status="error"
          role="alert"
          title="Could not load framework suggestions."
          endContent={<Button label="Retry" variant="secondary" onClick={suggestions.retry} />}
        />
      )}

      {suggestions.state.kind === "loading" && (
        <RegionSkeleton label="Loading framework suggestions" rows={3} />
      )}

      {showEmptyWithoutFilters && emptyState}

      {showTable && (
        <>
          <FilterBar
            label="Filter framework suggestions"
            count={filterCountText(rows.length, suggestions.pageNumber, suggestions.hasMore)}
          >
            <Selector
              label="Framework"
              isLabelHidden
              options={[...SUGGESTION_FRAMEWORK_OPTIONS]}
              value={filters.framework ?? null}
              placeholder="All frameworks"
              hasClear
              isOptional
              onChange={(value) => updateFilters({
                framework: isSuggestionFramework(value ?? null) ? (value as FrameworkTagKind) : undefined,
              })}
            />
            <Selector
              label="Suggestion status"
              isLabelHidden
              options={[...SUGGESTION_STATUS_OPTIONS]}
              value={filters.status ?? null}
              placeholder="All statuses"
              hasClear
              isOptional
              onChange={(value) => updateFilters({
                status: isSuggestionStatus(value ?? null) ? (value as ProwlerSuggestionStatus) : undefined,
              })}
            />
          </FilterBar>

          {suggestions.state.kind === "error" && suggestions.state.page && (
            <Banner
              status="warning"
              role="alert"
              title={suggestions.pageNumber === 1
                ? "Could not refresh framework suggestions."
                : "Could not load the next page of framework suggestions."}
              description="Showing the last loaded page."
              endContent={<Button label="Retry" variant="secondary" onClick={suggestions.retry} />}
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
              <Pagination
                variant="none"
                label="Framework suggestion pages"
                page={suggestions.pageNumber}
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
