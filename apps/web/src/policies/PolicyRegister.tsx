import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { pixel, proportional, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useId, type KeyboardEvent, type ReactNode, type Ref } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { useIsNarrow } from "../ui/breakpoints";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  RegisterTable,
  SelectionToolbarSlot,
  TightStack,
} from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { policyRecordHref } from "./policyRoute";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import type { Policy, PolicyReviewFilter, PolicyState } from "./transport";

export type PolicyOwnerOption = { value: string; label: string };

const STATE_OPTIONS: { value: PolicyState; label: string }[] = [
  { value: "draft", label: "Draft" },
  { value: "in_review", label: "In review" },
  { value: "changes_requested", label: "Changes requested" },
  { value: "approved", label: "Approved" },
  { value: "in_force", label: "In force" },
  { value: "superseded", label: "Superseded" },
  { value: "retired", label: "Retired" },
];

const REVIEW_OPTIONS: { value: PolicyReviewFilter; label: string }[] = [
  { value: "overdue", label: "Overdue" },
  { value: "scheduled", label: "Scheduled" },
  { value: "none", label: "No review date" },
];

type Props = {
  policies: Policy[];
  /** True when at least one page has loaded for the current query. */
  hasPage: boolean;
  /** True while a search or filter request is loading its first page. */
  searching: boolean;
  /** True when older pages remain on the server. */
  hasOlder: boolean;
  /** Current search input value (controlled by `PolicyLibrary`). */
  query: string;
  /** Active trimmed server-side search query. */
  activeQuery: string;
  stateFilter: readonly PolicyState[];
  ownerFilter: readonly string[];
  reviewFilter: readonly PolicyReviewFilter[];
  ownerOptions: readonly PolicyOwnerOption[];
  onQueryChange: (next: string) => void;
  onQueryKeyDown?: (event: KeyboardEvent<HTMLInputElement>) => void;
  onStateFilterChange: (next: PolicyState[]) => void;
  onOwnerFilterChange: (next: string[]) => void;
  onReviewFilterChange: (next: PolicyReviewFilter[]) => void;
  onClearFilters: () => void;
  canOpen: boolean;
  canManage?: boolean;
  peekId?: string | null;
  onPeek: (policy: Policy) => void;
  onOpen: (policy: Policy) => void;
  rowRef: (id: string) => Ref<HTMLAnchorElement>;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  tablePlugins?: Record<string, TablePlugin<Policy>>;
  tableRef?: Ref<HTMLTableElement>;
  selectionToolbar?: ReactNode;
  isAutoHeight?: boolean;
  notice?: ReactNode;
};

function PolicyTitleLink({
  policy,
  disabled,
  isCurrent,
  onSelect,
  linkRef,
  ariaDescribedBy,
}: {
  policy: Policy;
  disabled: boolean;
  isCurrent: boolean;
  onSelect: (policy: Policy) => void;
  linkRef: Ref<HTMLAnchorElement>;
  ariaDescribedBy?: string;
}) {
  return (
    <Link
      ref={linkRef}
      href={policyRecordHref(policy.id)}
      aria-current={isCurrent ? "true" : undefined}
      aria-describedby={ariaDescribedBy}
      aria-disabled={disabled ? "true" : undefined}
      onClick={(event) => {
        if (disabled) {
          event.preventDefault();
          return;
        }
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onSelect(policy);
      }}
    >
      <WrittenText as="span" type="label" weight="semibold" dir="auto">{policy.title}</WrittenText>
    </Link>
  );
}

/** The revision number shown beside the state when it is not already the in-force revision named under the title. */
function stateRevision(policy: Policy): number | undefined {
  return policy.currentState === "in_force" && policy.inForceRevision === policy.currentRevision
    ? undefined
    : policy.currentRevision;
}

/** Which revision is in force, beside the owner: the in-force revision alone when the state already says so. */
function inForceText(policy: Policy) {
  if (policy.inForceRevision === null) return "Nothing in force";
  return policy.currentState === "in_force"
    ? `Revision ${policy.inForceRevision}`
    : `Revision ${policy.inForceRevision} in force`;
}

/** Wide row: the title link over one muted line with the owner and the in-force revision. */
function WidePolicyRow({
  policy,
  disabled,
  isCurrent,
  onSelect,
  linkRef,
}: {
  policy: Policy;
  disabled: boolean;
  isCurrent: boolean;
  onSelect: (policy: Policy) => void;
  linkRef: Ref<HTMLAnchorElement>;
}) {
  const factsId = useId();
  return (
    <ItemLines
      lead={(
        <PolicyTitleLink
          policy={policy}
          disabled={disabled}
          isCurrent={isCurrent}
          onSelect={onSelect}
          linkRef={linkRef}
          ariaDescribedBy={factsId}
        />
      )}
      supporting={(
        <TightStack as="span" id={factsId}>
          <InlineFacts
            items={[
              <bdi key="owner">{personInSentence(policy.owner ?? policy.ownerMemberId)}</bdi>,
              inForceText(policy),
            ]}
          />
        </TightStack>
      )}
    />
  );
}

/** Which earlier revision is in force when the current revision is not the one in force. */
function priorInForceText(policy: Policy): string | null {
  if (policy.currentState === "in_force" || policy.inForceRevision === null) return null;
  return `Revision ${policy.inForceRevision} in force`;
}

/**
 * Stacked row below 640 px: title link straight to the full record page, state and review date,
 * and owner/in-force metadata within three layers (DESIGN.md 1.2 & 4.3).
 */
function StackedPolicyRow({
  policy,
  disabled,
  isCurrent,
  onOpen,
  linkRef,
}: {
  policy: Policy;
  disabled: boolean;
  isCurrent: boolean;
  onOpen: (policy: Policy) => void;
  linkRef: Ref<HTMLAnchorElement>;
}) {
  const statusId = useId();
  const factsId = useId();
  const priorInForce = priorInForceText(policy);
  const hasReviewDate = policy.inForceRevision !== null && policy.nextReviewOn !== null;
  return (
    <ItemLines
      lead={(
        <PolicyTitleLink
          policy={policy}
          disabled={disabled}
          isCurrent={isCurrent}
          onSelect={onOpen}
          linkRef={linkRef}
          ariaDescribedBy={`${statusId} ${factsId}`}
        />
      )}
      supporting={(
        <TightStack as="span" id={factsId}>
          <InlineFacts
            items={[
              <bdi key="owner">{personInSentence(policy.owner ?? policy.ownerMemberId)}</bdi>,
              priorInForce,
            ]}
          />
        </TightStack>
      )}
    >
      <TightStack as="span" id={statusId}>
        <InlineRow as="span">
          <PolicyStatus state={policy.currentState} revision={policy.currentRevision} />
          {hasReviewDate && <PolicyNextReview policy={policy} prefix="Next review" />}
        </InlineRow>
      </TightStack>
    </ItemLines>
  );
}

export default function PolicyRegister({
  policies,
  hasPage,
  searching,
  hasOlder,
  query,
  activeQuery,
  stateFilter,
  ownerFilter,
  reviewFilter,
  ownerOptions,
  onQueryChange,
  onQueryKeyDown,
  onStateFilterChange,
  onOwnerFilterChange,
  onReviewFilterChange,
  onClearFilters,
  canOpen,
  canManage = true,
  peekId = null,
  onPeek,
  onOpen,
  rowRef,
  recentlySavedRowId,
  onRecentlySavedEnd,
  tablePlugins,
  tableRef,
  selectionToolbar,
  isAutoHeight = false,
  notice,
}: Props) {
  const narrow = useIsNarrow();
  const openWide = (policy: Policy) => (
    <WidePolicyRow
      policy={policy}
      disabled={!canOpen}
      isCurrent={peekId === policy.id}
      onSelect={narrow ? onOpen : onPeek}
      linkRef={rowRef(policy.id)}
    />
  );

  // Next review keeps a fixed 152 px so an overdue date (icon + unwrapped date inside balanced cell padding)
  // never clips from 640 px up; the title column takes what remains with minWidth 0 so all three fit the column.
  const wide: TableColumn<Policy>[] = [
    { key: "title", header: "Policy", width: proportional(2.8, { minWidth: 0 }), renderCell: openWide },
    {
      key: "state", header: "State", width: proportional(2.1, { minWidth: 0 }),
      renderCell: (policy) => <PolicyStatus state={policy.currentState} revision={stateRevision(policy)} />,
    },
    { key: "nextReview", header: "Next review", width: pixel(152),
      renderCell: (policy) => (policy.inForceRevision !== null && policy.nextReviewOn !== null ? <PolicyNextReview policy={policy} /> : null) },
  ];
  const stacked: TableColumn<Policy>[] = [
    {
      key: "title", header: "Policy", width: proportional(1, { minWidth: 0 }),
      renderCell: (policy) => (
        <StackedPolicyRow
          policy={policy}
          disabled={!canOpen}
          isCurrent={peekId === policy.id}
          onOpen={onOpen}
          linkRef={rowRef(policy.id)}
        />
      ),
    },
  ];

  const hasFacetFilters = stateFilter.length > 0 || ownerFilter.length > 0 || reviewFilter.length > 0;
  const isFiltered = activeQuery.length > 0 || hasFacetFilters;
  if (hasPage && policies.length === 0 && !isFiltered && query.trim().length === 0) {
    return (
      <EmptyState title="No policies yet" headingLevel={3}
        description={
          canManage
            ? "Create a policy to record who owns it, when it takes effect and when it is next reviewed."
            : "Policies added to the workspace appear here."
        } />
    );
  }

  const countText = !hasPage
    ? undefined
    : hasOlder
      ? `Showing ${policies.length} policies`
      : `${policies.length} ${policies.length === 1 ? "policy" : "policies"}`;

  const filterBar = (
    <FilterBar label="Filter policies" count={countText}>
      <TextInput
        label="Search policies"
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder="Search policies"
        hasClear
        value={query}
        onChange={(next) => {
          if (next.trim() !== activeQuery) onRecentlySavedEnd?.();
          onQueryChange(next);
        }}
        onKeyDown={onQueryKeyDown}
      />
      <MultiSelector
        label="State"
        isLabelHidden
        placeholder="Any state"
        triggerDisplay="labels"
        hasClear
        value={[...stateFilter]}
        options={STATE_OPTIONS}
        onChange={(values) => {
          onRecentlySavedEnd?.();
          onStateFilterChange(values as PolicyState[]);
        }}
      />
      {ownerOptions.length > 0 && (
        <MultiSelector
          label="Owner"
          isLabelHidden
          placeholder="Any owner"
          triggerDisplay="labels"
          hasClear
          value={[...ownerFilter]}
          options={[...ownerOptions]}
          onChange={(values) => {
            onRecentlySavedEnd?.();
            onOwnerFilterChange(values);
          }}
        />
      )}
      <MultiSelector
        label="Next review"
        isLabelHidden
        placeholder="Any review date"
        triggerDisplay="labels"
        hasClear
        value={[...reviewFilter]}
        options={REVIEW_OPTIONS}
        onChange={(values) => {
          onRecentlySavedEnd?.();
          onReviewFilterChange(values as PolicyReviewFilter[]);
        }}
      />
    </FilterBar>
  );

  return (
    <ContentStack>
      <SelectionToolbarSlot
        filterBar={filterBar}
        selectionToolbar={!isAutoHeight ? selectionToolbar : undefined}
      />
      {notice}
      {searching && !hasPage ? (
        <RegionSkeleton label="Searching policies" rows={2} />
      ) : hasPage && policies.length === 0 ? (
        <EmptyState title="No policies match" headingLevel={3}
          description={hasFacetFilters ? "Change or clear the search or filters to see more policies." : "Change the search to see more policies."}
          actions={(
            <Button
              label={hasFacetFilters ? "Clear filters" : "Clear search"}
              variant="secondary"
              onClick={onClearFilters}
            />
          )} />
      ) : hasPage ? (
        <>
          <RegisterTable
            kind="records"
            tableRef={tableRef}
            aria-label="Policies"
            aria-busy={searching}
            data={policies}
            idKey="id"
            emptyState={false}
            columns={wide}
            narrowColumns={stacked}
            plugins={tablePlugins}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={onRecentlySavedEnd}
          />
          {isAutoHeight && selectionToolbar}
        </>
      ) : null}
    </ContentStack>
  );
}
