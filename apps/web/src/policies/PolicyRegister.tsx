import { PersonCell } from "../ui/layout/RowFacts";
import { GroupMark, type GroupTone } from "../ui/layout/GroupMark";
import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { proportional, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useId, type KeyboardEvent, type ReactNode, type Ref } from "react";
import { commentColumn } from "../comments/CommentCount";
import { type CommentCounts, commentFact } from "../comments/transport";
import { personInSentence } from "../program-scope/ScopeRecords";
import { useIsNarrow } from "../ui/breakpoints";
import {
  ActionLink,
  Actions,
  ContentStack,
  EmptyState,
  FilterBar,
  InlineFacts,
  NarrowFilters,
  RegisterTable,
  RowSection,
  RowSections,
  RowSummary,
  type RowColumn,
  SelectAllRow,
  type SelectAllState,
} from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { policyRecordHref } from "./policyRoute";
import type { PolicySectionKey } from "./policySections";
import { DateText } from "../ui/DateText";
import PolicyStatus, { acknowledgementText, PolicyNextReview } from "./PolicyStatus";
import type { Policy, PolicyReviewFilter, PolicyState } from "./transport";

/** The mark each group's heading carries. */
const SECTION_TONES: Record<PolicySectionKey, GroupTone> = {
  needs_decision: "attention", review_overdue: "danger", drafts: "idle", in_force: "good", retired: "idle",
};

export type PolicyOwnerOption = { value: string; label: string };

/** One group of the library as the register draws it: the rows it shows now, out of `count`. */
export type PolicySectionView = {
  key: PolicySectionKey;
  label: string;
  count: number;
  rows: Policy[];
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
  /** Shows the rest of the group's rows, after its first ones. */
  onShowAll: () => void;
  tableRef: (table: HTMLTableElement | null) => void;
};

const STATE_OPTIONS: { value: PolicyState; label: string }[] = [
  { value: "draft", get label() { return translate("policies.draft"); } },
  { value: "in_review", get label() { return translate("policies.inReview"); } },
  { value: "changes_requested", get label() { return translate("policies.changesRequested"); } },
  { value: "approved", get label() { return translate("policies.approved"); } },
  { value: "in_force", get label() { return translate("policies.inForce"); } },
  { value: "superseded", get label() { return translate("policies.superseded"); } },
  { value: "retired", get label() { return translate("policies.retired"); } },
];

const REVIEW_OPTIONS: { value: PolicyReviewFilter; label: string }[] = [
  { value: "overdue", get label() { return translate("policies.overdue"); } },
  { value: "scheduled", get label() { return translate("policies.scheduled"); } },
  { value: "none", get label() { return translate("policies.noReviewDate"); } },
];

type Props = {
  /** Comment counts by policy ID; a policy not listed has none. */
  commentCounts?: ReadonlyMap<string, CommentCounts>;
  policies: Policy[];
  /** True when at least one page has loaded for the current query. */
  hasPage: boolean;
  /** True while a search or filter request is loading its first page. */
  searching: boolean;
  /** Current search input value (controlled by `PolicyLibrary`); while it holds a search, an empty page is "no match". */
  query: string;
  /** Active trimmed server-side search query. */
  activeQuery: string;
  stateFilter: readonly PolicyState[];
  ownerFilter: readonly string[];
  reviewFilter: readonly PolicyReviewFilter[];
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
  /** Previous and Next under the rows (`RecordPages`). */
  pagination?: ReactNode;
  /** The whole library grouped by state, in place of the one paged table; null keeps the paged table. */
  sections?: readonly PolicySectionView[] | null;
  /** The one select-all over the groups, while rows can be selected. */
  selectAll?: SelectAllState;
  /** Whether the groups are still waiting for the library's later pages. */
  sectionsBusy?: boolean;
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
  ariaDescribedBy: string;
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
      <bdi>{policy.title}</bdi>
    </Link>
  );
}

/**
 * The revision number shown beside the state when it tells something: not when it is the in-force revision named in
 * the meta line, and not while the policy has only its first revision.
 */
function stateRevision(policy: Policy): number | undefined {
  if (policy.currentRevision === 1) return undefined;
  return policy.currentState === "in_force" && policy.inForceRevision === policy.currentRevision
    ? undefined
    : policy.currentRevision;
}

/** Which revision is in force, beside the owner: said only when the policy has had more than one revision. */
function inForceText(policy: Policy) {
  // Nothing in force is what the row's Draft, In review or Approved chip already says.
  if (policy.inForceRevision === null) return undefined;
  if (policy.inForceRevision === 1 && policy.currentRevision === 1) return undefined;
  return policy.currentState === "in_force"
    ? translate("policies.numberedRevision", { value: formatInlineCount(policy.inForceRevision) })
    : translate("policies.inForceRevision", { value: formatInlineCount(policy.inForceRevision) });
}

/** Since when the revision in force applies. */
function effectiveDate(policy: Policy) {
  return policy.inForceRevision !== null && policy.effectiveFrom ? <DateText value={policy.effectiveFrom} /> : undefined;
}

/** How many of the people a policy is assigned to acknowledged it; a policy assigned to no one says nothing. */
function assignedText({ acknowledgements }: Policy) {
  return acknowledgements && acknowledgements.assigned > 0 ? acknowledgementText(acknowledgements) : undefined;
}

/**
 * One policy as a list row: the title, its state at the end of the title line, and one muted line with the owner,
 * the revision in force and the next review. The title link is described by the state and that line.
 */
/** The state a group's heading already names, so its rows in that state show no status of their own. */
const GROUP_STATE: Partial<Record<PolicySectionKey, PolicyState>> = { drafts: "draft", in_force: "in_force", retired: "retired" };

function PolicyRow({ policy, commentCounts, hasThreadsColumn, hasStatus, hasRevisionColumn, hasEffectiveColumn, hasAcknowledgementsColumn, disabled, isCurrent, onSelect, linkRef, groupState }: {
  commentCounts: CommentCounts | undefined;
  /** The state the row's group heading names: a row in that state shows no status. */
  groupState?: PolicyState;
  /** Whether a policy of the list has an open thread: the place for it exists only then. */
  hasThreadsColumn: boolean;
  /** Whether a row of the list shows a state its group does not name: the place for it exists only then. */
  hasStatus: boolean;
  /** Whether a policy of the list names a revision: the column exists only then. */
  hasRevisionColumn: boolean;
  /** Whether a policy of the list is in force with a date it took effect: the column exists only then. */
  hasEffectiveColumn: boolean;
  /** Whether a policy of the list is assigned to anyone: the column exists only then. */
  hasAcknowledgementsColumn: boolean;
  policy: Policy;
  disabled: boolean;
  isCurrent: boolean;
  onSelect: (policy: Policy) => void;
  linkRef: Ref<HTMLAnchorElement>;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const statusId = useId();
  const factsId = useId();
  const columns: RowColumn[] = [
    ...(hasRevisionColumn ? [{ key: "revision", size: "text" as const, content: inForceText(policy) }] : []),
    { key: "owner", size: "person", content: policy.owner ? <PersonCell person={policy.owner} label={personInSentence(policy.owner)} /> : <bdi>{personInSentence(policy.ownerMemberId)}</bdi> },
    {
      key: "review",
      size: "date",
      content: policy.inForceRevision !== null
        ? <PolicyNextReview policy={policy} prefix={t("policies.nextReview")} size="supporting" />
        : undefined,
    },
    ...(hasEffectiveColumn ? [{ key: "effective", size: "text" as const, content: effectiveDate(policy) }] : []),
    ...(hasAcknowledgementsColumn ? [{ key: "acknowledgements", size: "text" as const, content: assignedText(policy) }] : []),
    ...(hasThreadsColumn ? [commentColumn(commentCounts, "short")] : []),
  ];
  return (
    <RowSummary
      wrapFacts
      title={(
        <PolicyTitleLink
          policy={policy}
          disabled={disabled}
          isCurrent={isCurrent}
          onSelect={onSelect}
          linkRef={linkRef}
          ariaDescribedBy={`${statusId} ${factsId}`}
        />
      )}
      status={policy.currentState === groupState ? undefined : <PolicyStatus state={policy.currentState} revision={stateRevision(policy)} />}
      statusId={statusId}
      meta={(
        <InlineFacts
          items={[
            <bdi key="owner">{personInSentence(policy.owner ?? policy.ownerMemberId)}</bdi>,
            inForceText(policy),
            policy.inForceRevision !== null
              && <PolicyNextReview key="review" policy={policy} prefix={t("policies.nextReview")} size="supporting" />,
            assignedText(policy),
          ]}
        />
      )}
      metaId={factsId}
      columns={columns}
      // A draft's status names its revision beside the chip.
      statusSize={hasStatus ? "long" : "none"}
      // The end slot, not the meta line: a phone cuts that line's end, and an open thread waits on someone.
      date={commentFact(commentCounts)}
    />
  );
}

export default function PolicyRegister({
  policies,
  hasPage,
  searching,
  query,
  activeQuery,
  stateFilter,
  ownerFilter,
  reviewFilter,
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
  pagination,
  sections,
  selectAll,
  sectionsBusy = false,
  commentCounts,
}: Props) {
  const { t } = useTranslation("policies-risks-checks");
  const narrow = useIsNarrow();
  // One row per policy (list-row spec): the title, its state at the end of the title line, and one muted line with
  // the owner, the revision in force and the next review. Wide screens open the peek; phones open the record.
  const hasRevisionColumn = policies.some((policy) => inForceText(policy) !== undefined);
  const hasStatus = !sections || sections.some(({ key, rows }) => rows.some(({ currentState }) => currentState !== GROUP_STATE[key]));
  const hasEffectiveColumn = policies.some((policy) => effectiveDate(policy) !== undefined);
  const hasAcknowledgementsColumn = policies.some((policy) => assignedText(policy) !== undefined);
  const columnsFor = (section?: PolicySectionKey): TableColumn<Policy>[] => [
    {
      key: "title", header: t("policies.policy"), width: proportional(1, { minWidth: 0 }),
      renderCell: (policy) => (
        <PolicyRow
          groupState={section === undefined ? undefined : GROUP_STATE[section]}
          commentCounts={commentCounts?.get(policy.id)}
          hasThreadsColumn={Boolean(commentCounts && commentCounts.size > 0)}
          hasStatus={hasStatus}
          hasRevisionColumn={hasRevisionColumn}
          hasEffectiveColumn={hasEffectiveColumn}
          hasAcknowledgementsColumn={hasAcknowledgementsColumn}
          policy={policy}
          disabled={!canOpen}
          isCurrent={peekId === policy.id}
          onSelect={narrow ? onOpen : onPeek}
          linkRef={rowRef(policy.id)}
        />
      ),
    },
  ];
  const columns = columnsFor();
  const factHeaders = [
    ...(hasRevisionColumn ? [{ key: "revision", label: t("policies.revision") }] : []),
    { key: "owner", label: t("policies.owner") },
    { key: "review", label: t("policies.reviewDate") },
    ...(hasEffectiveColumn ? [{ key: "effective", label: t("policies.effectiveFrom") }] : []),
    ...(hasAcknowledgementsColumn ? [{ key: "acknowledgements", label: t("policies.acknowledgements") }] : []),
  ];
  const firstOpen = sections?.find((section) => section.isOpen);

  const hasFacetFilters = stateFilter.length > 0 || ownerFilter.length > 0 || reviewFilter.length > 0;
  const isFiltered = activeQuery.length > 0 || hasFacetFilters;
  if (hasPage && policies.length === 0 && !isFiltered && query.trim().length === 0) {
    return (
      <EmptyState
        headingLevel={2}
        variant="first-use"
        hint={
          canManage
            ? t("policies.createPolicyHint")
            : t("policies.policyListHint")
        }
      >
        {t("policies.noPoliciesYet")}
      </EmptyState>
    );
  }

  return (
    <ContentStack>
      {notice}
      {searching && !hasPage ? (
        <RegionSkeleton label={t("policies.searchingPolicies")} rows={2} />
      ) : hasPage && policies.length === 0 ? (
        <EmptyState
          headingLevel={2}
          variant="no-results"
          action={(
            <Button
              label={hasFacetFilters ? t("policies.clearFilters") : t("policies.clearSearch")}
              variant="secondary"
              onClick={onClearFilters}
            />
          )}
        >
          {t("policies.noPoliciesMatch")}
        </EmptyState>
      ) : hasPage && sections ? (
        <>
          {tablePlugins && selectAll && <SelectAllRow selectAll={selectAll} />}
          <RowSections>
            {sections.map((section) => (
              <RowSection
                key={section.key}
                label={section.label}
                mark={<GroupMark tone={SECTION_TONES[section.key]} />}
                count={section.count}
                isOpen={section.isOpen}
                onOpenChange={section.onOpenChange}
              >
                <RegisterTable
                  kind="records"
                  tableRef={section.tableRef}
                  aria-label={section.label}
                  aria-busy={searching || sectionsBusy}
                  data={section.rows}
                  idKey="id"
                  emptyState={false}
                  columns={columnsFor(section.key)}
                  // All groups switch column mode together, but only the first open group labels the columns.
                  factHeaders={section === firstOpen ? factHeaders : []}
                  factNames={factHeaders}
                  isOneColumnList
                  plugins={tablePlugins}
                  hasSelectAll={false}
                  recentlySavedRowId={recentlySavedRowId}
                  onRecentlySavedEnd={onRecentlySavedEnd}
                />
                {section.rows.length < section.count && (
                  <Actions isFlush>
                    <ActionLink label={t("policies.showAll", { value: formatInlineCount(section.count) })} onClick={section.onShowAll} />
                  </Actions>
                )}
              </RowSection>
            ))}
          </RowSections>
          {isAutoHeight && selectionToolbar}
        </>
      ) : hasPage ? (
        <>
          <RegisterTable
            kind="records"
            tableRef={tableRef}
            aria-label={t("policies.policies")}
            aria-busy={searching}
            data={policies}
            idKey="id"
            emptyState={false}
            columns={columns}
            factHeaders={factHeaders}
            isOneColumnList
            plugins={tablePlugins}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={onRecentlySavedEnd}
            pagination={pagination}
          />
          {isAutoHeight && selectionToolbar}
        </>
      ) : null}
    </ContentStack>
  );
}

/**
 * The All view's search and filters, at the right end of the register's views row (`ViewTabs`): search, State, Owner
 * and Next review, then the count.
 */
export function PolicyFilterBar({
  query,
  activeQuery,
  stateFilter,
  ownerFilter,
  reviewFilter,
  ownerOptions,
  count,
  onQueryChange,
  onQueryKeyDown,
  onStateFilterChange,
  onOwnerFilterChange,
  onReviewFilterChange,
  onRecentlySavedEnd,
}: {
  query: string;
  activeQuery: string;
  stateFilter: readonly PolicyState[];
  ownerFilter: readonly string[];
  reviewFilter: readonly PolicyReviewFilter[];
  ownerOptions: readonly PolicyOwnerOption[];
  count?: ReactNode;
  onQueryChange: (next: string) => void;
  onQueryKeyDown?: (event: KeyboardEvent<HTMLInputElement>) => void;
  onStateFilterChange: (next: PolicyState[]) => void;
  onOwnerFilterChange: (next: string[]) => void;
  onReviewFilterChange: (next: PolicyReviewFilter[]) => void;
  onRecentlySavedEnd?: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const narrow = useIsNarrow();
  const facets = (
    <>
      <MultiSelector
        label={t("policies.state")}
        isLabelHidden
        placeholder={t("policies.state")}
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
          label={t("policies.owner")}
          isLabelHidden
          placeholder={t("policies.owner")}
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
        label={t("policies.nextReview")}
        isLabelHidden
        placeholder={t("policies.reviewDate")}
        triggerDisplay="labels"
        hasClear
        value={[...reviewFilter]}
        options={REVIEW_OPTIONS}
        onChange={(values) => {
          onRecentlySavedEnd?.();
          onReviewFilterChange(values as PolicyReviewFilter[]);
        }}
      />
    </>
  );
  return (
    <FilterBar label={t("policies.filterPolicies")} count={narrow && count ? <VisuallyHidden role="status">{count}</VisuallyHidden> : count}>
      <TextInput
        label={t("policies.searchPolicies")}
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder={t("policies.searchPolicies")}
        hasClear
        value={query}
        onChange={(next) => {
          if (next.trim() !== activeQuery) onRecentlySavedEnd?.();
          onQueryChange(next);
        }}
        onKeyDown={onQueryKeyDown}
      />
      {narrow ? (
        // Below 40rem the facets sit behind one "Filters" button on the search's line, as the controls register's do.
        <NarrowFilters
          activeCount={[stateFilter.length > 0, ownerFilter.length > 0, reviewFilter.length > 0].filter(Boolean).length}
        >
          {facets}
        </NarrowFilters>
      ) : facets}
    </FilterBar>
  );
}
