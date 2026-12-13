import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useMemo, useRef, type ReactNode } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { useIsNarrow } from "../ui/breakpoints";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
  ViewTabs,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { personName } from "../ui/personName";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { vendorMark } from "./catalog";
import {
  NO_TIER,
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
} from "./transport";
import type { Loaded } from "./useVendors";
import { CertificateText, ReviewDue, VendorStatusText } from "./VendorFacts";

/**
 * The Vendors register table, filter bar (search, status, tier, owner kept in the URL with count),
 * and cursor Pagination with real page links (DESIGN.md 4.3).
 */
export function VendorList({
  route,
  state,
  canManage,
  isReviewer,
  primaryAction,
  overlays,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onRetry,
  onRoute,
}: {
  route: VendorRoute;
  state: Loaded<VendorPage>;
  canManage: boolean;
  isReviewer: boolean;
  primaryAction?: ReactNode;
  overlays?: ReactNode;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onRetry: () => void;
  onRoute: (next: Partial<VendorRoute>, replace?: boolean) => void;
}) {
  const narrow = useIsNarrow();
  const page = state.data;
  const vendors = page?.vendors ?? [];
  const noun = route.view === "subprocessors" ? "subprocessors" : "vendors";
  const hasFilters = Boolean(route.search.trim())
    || (route.view !== "subprocessors" && route.status.length > 0)
    || route.tier.length > 0
    || route.owner.length > 0;
  const pageNumber = route.before ? 2 : 1;
  const nextBefore = page?.nextBefore ?? null;

  const searchBox = useDebouncedSearch(route.search, (committed) => {
    onRoute({ search: committed, before: null }, true);
  });
  const { discardPending } = searchBox;
  const prevNavRef = useRef({ peekId: route.peekId, before: route.before });
  useEffect(() => {
    if (prevNavRef.current.peekId !== route.peekId || prevNavRef.current.before !== route.before) {
      prevNavRef.current = { peekId: route.peekId, before: route.before };
      discardPending();
    }
  }, [discardPending, route.before, route.peekId]);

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
      .map((owner) => ({ value: owner.id, label: personName(owner) }))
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
    return mark ? <Mark kind={mark.kind} id={mark.id} lazy>{link}</Mark> : link;
  };

  // One column of two-line rows at every width (list-row spec): the name with its status at the end of the title line,
  // over owner, tier and next review, with the certificate in the end slot of that line.
  const columns: TableColumn<Vendor>[] = [{
    key: "vendor",
    header: "Vendor",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (vendor) => (
      <RowSummary
        title={rowLead(vendor)}
        status={<VendorStatusText status={vendor.status} />}
        meta={(
          <InlineFacts
            items={[
              personInSentence(vendor.owner),
              vendor.tier ? `${tierLabels[vendor.tier]} tier` : "No tier",
              <ReviewDue key="review" vendor={vendor} prefix="Next review" />,
            ]}
          />
        )}
        date={<CertificateText vendor={vendor} />}
      />
    ),
  }];

  const showListChrome = hasFilters
    || Boolean(route.before)
    || Boolean(page && (page.total > 0 || vendors.length > 0));
  const singular = route.view === "subprocessors" ? "subprocessor" : "vendor";
  // The count is a plain number; "of" appears only when this page holds part of what matches.
  const countText = page
    ? page.total > vendors.length
      ? `${vendors.length} of ${page.total} ${noun}`
      : `${page.total} ${page.total === 1 ? singular : noun}`
    : undefined;

  const toolbar = (
    <FilterBar
      label="Filter vendors"
      count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
    >
      <TextInput
        label="Search vendors"
        isLabelHidden
        placeholder="Search by name"
        type="search"
        enterKeyHint="search"
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
      {route.view !== "subprocessors" && (
        <MultiSelector
          label="Status"
          isLabelHidden
          placeholder="Status"
          hasClear
          value={route.status}
          options={VENDOR_STATUSES.map((status) => ({ value: status, label: statusLabels[status] }))}
          onChange={(values) => updateListRoute({ status: values as VendorStatus[], before: null })}
        />
      )}
      <MultiSelector
        label="Tier"
        isLabelHidden
        placeholder="Tier"
        hasClear
        value={route.tier}
        options={VENDOR_TIER_FILTERS.map((tier) => ({
          value: tier,
          label: tier === NO_TIER ? "No tier" : tierLabels[tier],
        }))}
        onChange={(values) => updateListRoute({ tier: values as VendorTierFilter[], before: null })}
      />
      <MultiSelector
        label="Owner"
        isLabelHidden
        placeholder="Owner"
        hasClear
        value={route.owner}
        options={ownerOptions}
        onChange={(values) => updateListRoute({ owner: values, before: null })}
      />
    </FilterBar>
  );

  const selectView = (value: string) => {
    const nextView = value === "subprocessors" ? "subprocessors" : "all";
    updateListRoute({
      view: nextView,
      ...(nextView === "subprocessors" ? { status: [] } : {}),
      before: null,
      peekId: null,
    });
  };

  // The two lists are the tabs row; the list's search, filters and count sit at its right end (tabs.md, toolbar.md).
  const tabs = (
    <ViewTabs
      label="Vendor lists"
      tabs={[
        { id: "all", label: "All vendors", href: vendorListHref(route, { view: "all", status: route.status, before: null, peekId: null }) },
        { id: "subprocessors", label: "Subprocessors", href: vendorListHref(route, { view: "subprocessors", status: [], before: null, peekId: null }) },
      ]}
      currentId={route.view}
      onSelect={selectView}
      end={showListChrome ? toolbar : undefined}
    />
  );

  const notice = state.status === "failed" ? (
    <PageFailure
      kind={page ? "refresh" : "load"}
      announcement="alert"
      title={page ? "Vendors could not be refreshed." : "Vendors could not be loaded."}
      description={page ? "Showing the last loaded list." : undefined}
      onRetry={onRetry}
    />
  ) : undefined;

  return (
    <Page
      type="register"
      primaryAction={primaryAction}
      tabs={tabs}
      notice={notice}
      overlays={overlays}
    >
      <ContentStack>
        {!page && state.status === "loading" ? (
          <RegionSkeleton label="Loading vendors" rows={3} />
        ) : vendors.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label={route.view === "subprocessors" ? "Subprocessors" : "Vendors"}
            aria-busy={state.status === "loading"}
            data={vendors}
            idKey="id"
            columns={columns}
            isOneColumnList
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={onRecentlySavedEnd}
            pagination={(route.before || nextBefore) ? (
              <Pagination
                variant="none"
                label="Vendor pages"
                page={pageNumber}
                hasMore={nextBefore !== null}
                onChange={() => undefined}
                getPageHref={(target) => vendorListHref(route, {
                  before: target < pageNumber || !nextBefore ? null : nextBefore,
                  peekId: null,
                })}
              />
            ) : undefined}
          />
        ) : page && route.before && page.total > 0 ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title={`No ${noun} on this page`}
            description="The register changed since this page was read; it starts again on the first page."
            actions={<Link href={vendorListHref(route, { before: null, peekId: null })}>Go to the first page</Link>}
          />
        ) : page && hasFilters ? (
          <EmptyState
            headingLevel={2}
            title={`No ${noun} match`}
            description="Change or clear the search or filters to see more."
            actions={(
              <Button
                label="Clear filters"
                variant="secondary"
                onClick={() => updateListRoute({ search: "", status: [], tier: [], owner: [], before: null })}
              />
            )}
          />
        ) : page && (
          <EmptyState
            headingLevel={2}
            title={route.view === "subprocessors" ? "No subprocessors in use" : "No vendors yet"}
            description={route.view === "subprocessors"
              ? "Vendors marked as subprocessors appear here once they are in use."
              : canManage
                ? "Start from the starter catalog or add a vendor to track its tier and reviews."
                : isReviewer
                  ? "Vendors selected in your audit engagements appear here."
                  : "Vendors added to the register appear here."}
          />
        )}
      </ContentStack>
    </Page>
  );
}
