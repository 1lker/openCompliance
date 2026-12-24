import { personOption } from "../ui/people/personOption";
import { sortHeader } from "../ui/layout/RegisterSort";
import { isSharedByAll, visibleProperties } from "../ui/listDisplay";
import { GroupedRegister, type PageGroups } from "../ui/layout/GroupedRegister";
import type { SelectAllState } from "../ui/layout/useBulkSelection";
import { useTranslation } from "react-i18next";
import { PersonCell } from "../ui/layout/RowFacts";
import { LevelMark } from "../ui/status/LevelMark";
import { formatInlineCount } from "./labels";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { proportional, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMemo, type ReactNode, type RefObject } from "react";
import { commentColumn } from "../comments/CommentCount";
import { type CommentCounts, commentFact } from "../comments/transport";
import { personInSentence } from "../program-scope/ScopeRecords";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  CursorPagination,
  FilterBar,
  InlineFacts,
  NarrowFilters,
  Page,
  PageFailure,
  RowSummary,
  type RowColumn,
  SelectionToolbarSlot,
  ViewTabs,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { personName } from "../ui/personName";
import { SortMenu } from "../ui/SortMenu";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { vendorMark } from "./catalog";
import {
  NO_TIER,
  VENDOR_SORT_OPTIONS,
  VENDOR_STATUSES,
  VENDOR_TIER_FILTERS,
  vendorListHref,
  vendorPeekHref,
  vendorRecordHref,
  type VendorRoute,
  type VendorTierFilter,
} from "./route";
import {
  statusLabels,
  tierLabels,
  type Vendor,
  type VendorOwnerRef,
  type VendorPage,
  type VendorStatus,
  type VendorSort,
} from "./transport";
import type { Loaded } from "./useVendors";
import { CertificateFact, ReviewFact, SignalFact, VendorStatusText } from "./VendorFacts";
import { ActionLink } from "../ui/layout/ActionLink";

/** A list change (search, filter, list or order) starts again on the first page. */
const FIRST_PAGE = { before: null, page: 1 } as const;

/**
 * The Vendors register table, filter bar (search, status, tier, owner kept in the URL with count, the sort
 * menu at its end), and Pagination with real page links (DESIGN.md 4.3): by cursor in the default newest
 * order, by page number in every other order.
 */
export function VendorList({
  route,
  state,
  canManage,
  isReviewer,
  primaryAction,
  secondaryActions,
  overlays,
  recentlySavedRowId,
  onRecentlySavedEnd,
  tableRef,
  groups,
  selectAll,
  tablePlugins,
  selectionToolbar,
  batchNotice,
  onRetry,
  onRoute,
  commentCounts,
}: {
  /** Comment counts by vendor ID; a vendor not listed has none. */
  commentCounts?: ReadonlyMap<string, CommentCounts>;
  route: VendorRoute;
  state: Loaded<VendorPage>;
  canManage: boolean;
  isReviewer: boolean;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  overlays?: ReactNode;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  tableRef?: RefObject<HTMLTableElement | null>;
  /** Row selection for Reassign owner, when the member may change owners in a batch. */
  groups: PageGroups<Vendor>;
  selectAll?: SelectAllState;
  tablePlugins?: { selection: TablePlugin<Vendor> };
  selectionToolbar?: ReactNode;
  /** The notice naming selected vendors a batch left as they were. */
  batchNotice?: ReactNode;
  onRetry: () => void;
  onRoute: (next: Partial<VendorRoute>, replace?: boolean) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const narrow = useIsNarrow();
  const isAutoHeight = useIsAutoHeightViewport();
  const page = state.data;
  const shown = visibleProperties(route, route.grouped ? "tier" : undefined);
  const vendors = page?.vendors ?? [];
  // Every vendor in the same status (all "In use"): the chip would repeat on every row, so the rows leave it out.
  const statusShared = isSharedByAll(vendors, (vendor) => vendor.status);
  const subprocessors = route.view === "subprocessors";
  const hasFilters = Boolean(route.search.trim())
    || (route.view !== "subprocessors" && route.status.length > 0)
    || route.tier.length > 0
    || route.owner.length > 0;
  const sorted = route.sort !== "newest";
  const pageNumber = sorted ? route.page : route.before ? 2 : 1;
  const nextBefore = page?.nextBefore ?? null;
  const hasMore = sorted ? (page?.hasMore ?? false) : nextBefore !== null;
  const pastFirstPage = sorted ? route.page > 1 : Boolean(route.before);

  const searchBox = useDebouncedSearch(route.search, (committed) => {
    onRoute({ search: committed, ...FIRST_PAGE }, true);
  }, { discardOn: `${route.peekId}|${route.before}|${route.page}` });

  const updateListRoute = (patch: Partial<VendorRoute>) => {
    const search = "search" in patch ? (patch.search ?? "") : searchBox.takeCommittedDraft();
    if ("search" in patch) searchBox.reset(search);
    onRoute({ ...patch, search }, true);
  };

  const ownerOptions = useMemo(() => {
    const map = new Map<string, VendorOwnerRef>();
    for (const owner of page?.owners ?? []) {
      if (!map.has(owner.id)) map.set(owner.id, owner);
    }
    for (const vendor of vendors) {
      if (!map.has(vendor.owner.id)) map.set(vendor.owner.id, vendor.owner);
    }
    return [...map.values()]
      .map((owner) => personOption(owner.id, personName(owner)))
      .sort((left, right) => left.label.localeCompare(right.label));
  }, [page?.owners, vendors]);

  // Below 640 px a heavy record's title links straight to its page so the user does not pass through two full screens (DESIGN.md 1.2).
  const rowHref = (vendor: Vendor) => (narrow ? vendorRecordHref(route, vendor.id) : vendorPeekHref(route, vendor.id));
  const rowLead = (vendor: Vendor) => {
    const link = (
      <Link href={rowHref(vendor)} aria-current={route.peekId === vendor.id ? "true" : undefined}>
        {vendor.name}
      </Link>
    );
    const mark = vendorMark(vendor.catalogVendorId);
    return <Mark kind={mark?.kind ?? "vendor"} id={mark?.id ?? null} lazy placeholder>{link}</Mark>;
  };

  const rowCertificate = (vendor: Vendor) => (vendor.certificateExpiresOn ? <CertificateFact vendor={vendor} /> : undefined);
  const showCertificate = vendors.some((vendor) => vendor.certificateExpiresOn);
  const rowColumns = (vendor: Vendor): RowColumn[] => [
    { key: "tier", size: "short", content: vendor.tier ? <LevelMark level={vendor.tier} label={tierLabels[vendor.tier]} isQuiet /> : tVendor("noTier") },
    { key: "owner", size: "person", content: <PersonCell person={vendor.owner} label={personInSentence(vendor.owner)} /> },
    { key: "review", size: "date", content: <ReviewFact vendor={vendor} inColumn /> },
    // A count of public facts, never a rating; vendors without a listed domain say nothing.
    { key: "signals", size: "time", content: vendor.publicSignals ? <SignalFact summary={vendor.publicSignals} /> : undefined },
    // A row names a certificate only when there is one; "No certificate" on every row says nothing the peek does not.
    ...(showCertificate ? [{ key: "certificate", size: "time" as const, content: rowCertificate(vendor) }] : []),
    // A place for comments only while a row of the list has one, so no register carries an empty column.
    ...(commentCounts && commentCounts.size > 0
      ? [commentColumn(commentCounts.get(vendor.id))]
      : []),
  ];

  // One column of two-line rows below a wide box (list-row spec): the name with its status at the end of the title line,
  // with the review in the end slot so the sortable heading follows it even when the other facts stack.
  const columns: TableColumn<Vendor>[] = [{
    key: "vendor",
    header: tVendor("vendor"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (vendor) => (
      <RowSummary
        title={rowLead(vendor)}
        status={statusShared ? undefined : <VendorStatusText status={vendor.status} />}
        meta={(
          <InlineFacts
            items={[
              shown("owner") && personInSentence(vendor.owner),
              shown("tier") && (vendor.tier ? tVendor("tierLevel", { level: tierLabels[vendor.tier] }) : tVendor("noTier")),
              // A count of public facts, never a rating; vendors without a listed domain say nothing.
              shown("signals") && vendor.publicSignals ? <SignalFact key="signals" summary={vendor.publicSignals} /> : false,
            ]}
          />
        )}
        columns={rowColumns(vendor).filter(({ key }) => shown(key))}
        date={(
          <>
            {shown("review") && <Text type="supporting" color="secondary" data-oc-fact="review"><ReviewFact vendor={vendor} inColumn /></Text>}
            <InlineFacts items={[
              shown("threads") && commentFact(commentCounts?.get(vendor.id)),
              shown("certificate") && vendor.certificateExpiresOn ? <CertificateFact key="certificate" vendor={vendor} /> : false,
            ]} />
          </>
        )}
      />
    ),
  }];

  const showListChrome = hasFilters
    || sorted
    || pastFirstPage
    || Boolean(page && (page.total > 0 || vendors.length > 0));

  // The count is a plain number; "of" appears only when this page holds part of what matches.
  const countText = page
    ? page.total > vendors.length
      ? tVendor(subprocessors ? "subprocessorsPage" : "vendorsPage", { shown: formatInlineCount(vendors.length), total: formatInlineCount(page.total) })
      : tVendor(subprocessors ? "subprocessorCount" : "vendorCount", { count: page.total, number: formatInlineCount(page.total) })
    : undefined;

  const changeSort = (sort: VendorSort) => updateListRoute({ sort, ...FIRST_PAGE });
  const sortHeaders = {
    title: sortHeader(route.sort, changeSort, tVendor("vendor"), "name_asc", "name_desc"),
    facts: shown("review") ? [{
      key: "review",
      ...sortHeader(route.sort, changeSort, tVendor("nextReview"), "next_review_asc", "next_review_desc"),
    }] : [],
  };
  const factHeaders = [
    { key: "tier", label: tVendor("tier") },
    { key: "owner", label: tVendor("owner") },
    { key: "review", label: tVendor("nextReview") },
    { key: "signals", label: tVendor("publicSignals") },
    ...(showCertificate ? [{ key: "certificate", label: tVendor("certificate") }] : []),
  ].filter(({ key }) => shown(key as "tier"));
  const sortControl = (
    <SortMenu
      settings={{
        display: route,
        groupLabel: tVendor("tier"),
        pageOnly: true,
        properties: {
          owner: tVendor("owner"),
          ...(!route.grouped ? { tier: tVendor("tier") } : {}),
          review: tVendor("nextReview"),
          certificate: tVendor("certificate"),
          signals: tVendor("signalProperty"),
          threads: tVendor("threadProperty"),
        },
        onDisplayChange: (display) => onRoute(display, true),
      }}
      options={VENDOR_SORT_OPTIONS}
      value={route.sort}
      onChange={changeSort}
    />
  );

  const facetCount = [
    route.view !== "subprocessors" && route.status.length > 0,
    route.tier.length > 0,
    route.owner.length > 0,
  ].filter(Boolean).length;
  const facets = (
    <>
      {route.view !== "subprocessors" && (
        <MultiSelector
          label={tVendor("status")}
          isLabelHidden
          placeholder={tVendor("status")}
          hasClear
          value={route.status}
          options={VENDOR_STATUSES.map((status) => ({ value: status, label: statusLabels[status] }))}
          onChange={(values) => updateListRoute({ status: values as VendorStatus[], ...FIRST_PAGE })}
        />
      )}
      <MultiSelector
        label={tVendor("tier")}
        isLabelHidden
        placeholder={tVendor("tier")}
        hasClear
        value={route.tier}
        options={VENDOR_TIER_FILTERS.map((tier) => ({
          value: tier,
          label: tier === NO_TIER ? tVendor("noTier") : tierLabels[tier],
        }))}
        onChange={(values) => updateListRoute({ tier: values as VendorTierFilter[], ...FIRST_PAGE })}
      />
      <MultiSelector
        label={tVendor("owner")}
        isLabelHidden
        placeholder={tVendor("owner")}
        hasClear
        value={route.owner}
        options={ownerOptions}
        onChange={(values) => updateListRoute({ owner: values, ...FIRST_PAGE })}
      />
    </>
  );

  const toolbar = (
    <FilterBar
      label={tVendor("filterVendors")}
      count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      endContent={sortControl}
    >
      <TextInput
        label={tVendor("searchVendors")}
        isLabelHidden
        placeholder={tVendor("searchByName")}
        type="search"
        enterKeyHint="search"
        startIcon="search"
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
      {narrow ? (
        // Below 40rem the facets sit behind one "Filters" button on the search's line, as the controls register's do.
        <NarrowFilters activeCount={facetCount}>{facets}</NarrowFilters>
      ) : facets}
    </FilterBar>
  );

  const selectView = (value: string) => {
    const nextView = value === "subprocessors" ? "subprocessors" : "all";
    updateListRoute({
      view: nextView,
      ...(nextView === "subprocessors" ? { status: [] } : {}),
      ...FIRST_PAGE,
      peekId: null,
    });
  };

  // The two lists are the tabs row; the list's search, filters and count sit at its right end (tabs.md, toolbar.md).
  const tabs = (
    <ViewTabs
      label={tVendor("vendorLists")}
      tabs={[
        { id: "all", label: tVendor("allVendors"), href: vendorListHref(route, { view: "all", status: route.status, ...FIRST_PAGE, peekId: null }) },
        { id: "subprocessors", label: tVendor("subprocessors"), href: vendorListHref(route, { view: "subprocessors", status: [], ...FIRST_PAGE, peekId: null }) },
      ]}
      currentId={route.view}
      onSelect={selectView}
      end={showListChrome ? toolbar : undefined}
    />
  );

  const failure = state.status === "failed" ? (
    <PageFailure
      kind={page ? "refresh" : "load"}
      announcement="alert"
      title={page ? tVendor("refreshFailed") : tVendor("loadFailed")}
      description={page ? tVendor("showingTheLastLoadedList") : undefined}
      onRetry={onRetry}
    />
  ) : undefined;
  const notice = failure && batchNotice ? (
    <ContentStack>
      {failure}
      {batchNotice}
    </ContentStack>
  ) : (failure ?? batchNotice);

  // While vendors are selected, their toolbar takes the place of the lists row (DESIGN.md 4.3, bulk actions).
  const listToolbar = (
    <SelectionToolbarSlot filterBar={tabs} selectionToolbar={!isAutoHeight ? selectionToolbar : undefined} />
  );

  return (
    <Page
      type="register"
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      toolbar={listToolbar}
      notice={notice}
      overlays={overlays}
    >
      <ContentStack>
        {!page && state.status === "loading" ? (
          <PageSkeleton kind="register" label={tVendor("loadingVendors")} />
        ) : vendors.length > 0 ? (
          <>
          <GroupedRegister
            groups={groups}
            selectAll={selectAll}
            groupLabel={(row) => row.tier ? tVendor("tierLevel", { level: tierLabels[row.tier] }) : tVendor("noTier")}
            kind="records"
            aria-label={route.view === "subprocessors" ? tVendor("subprocessors") : tVendor("vendors")}
            aria-busy={state.status === "loading"}
            tableRef={tableRef}
            data={vendors}
            idKey="id"
            columns={columns}
            factHeaders={factHeaders}
            sortHeaders={sortHeaders}
            isOneColumnList
            plugins={tablePlugins}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={onRecentlySavedEnd}
            pagination={(pastFirstPage || hasMore) ? (
              <CursorPagination
                label={tVendor("vendorPages")}
                page={pageNumber}
                hasMore={hasMore}
                onChange={() => undefined}
                getPageHref={(target) => vendorListHref(route, sorted
                  ? { before: null, page: Math.max(target, 1), peekId: null }
                  : { before: target < pageNumber || !nextBefore ? null : nextBefore, page: 1, peekId: null })}
              />
            ) : undefined}
          />
          {isAutoHeight && selectionToolbar}
          </>
        ) : page && pastFirstPage && page.total > 0 ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title={tVendor(subprocessors ? "noSubprocessorsPage" : "noVendorsPage")}
            description={tVendor("registerChanged")}
            actions={<ActionLink href={vendorListHref(route, { ...FIRST_PAGE, peekId: null })} label={tVendor("goToTheFirstPage")} />}
          />
        ) : page && hasFilters ? (
          <EmptyState
            headingLevel={2}
            title={tVendor(subprocessors ? "noSubprocessorsMatch" : "noVendorsMatch")}
            description={tVendor("changeFilters")}
            actions={(
              <Button
                label={tVendor("clearFilters")}
                variant="secondary"
                onClick={() => updateListRoute({ search: "", status: [], tier: [], owner: [], ...FIRST_PAGE })}
              />
            )}
          />
        ) : page && (
          <EmptyState
            headingLevel={2}
            title={route.view === "subprocessors" ? tVendor("noSubprocessorsInUse") : tVendor("noVendorsYet")}
            description={route.view === "subprocessors"
              ? tVendor("subprocessorsHint")
              : canManage
                ? tVendor("starterHint")
                : isReviewer
                  ? tVendor("auditHint")
                  : tVendor("registerHint")}
          />
        )}
      </ContentStack>
    </Page>
  );
}
