import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useId, useMemo, useRef, type ReactNode } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { useIsCompact, useIsNarrow } from "../ui/breakpoints";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  ItemLines,
  Page,
  PageFailure,
  RegisterTable,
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
import { CertificateText, ReviewDue, VendorOwner, VendorStatusText } from "./VendorFacts";

/**
 * The Vendors register table, filter bar (search, status, tier, owner kept in the URL with count),
 * and cursor Pagination with real page links (DESIGN.md 4.3).
 */
export function VendorList({
  route,
  state,
  canManage,
  isReviewer,
  description,
  primaryAction,
  overlays,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onAdd,
  onRetry,
  onRoute,
}: {
  route: VendorRoute;
  state: Loaded<VendorPage>;
  canManage: boolean;
  isReviewer: boolean;
  description?: string;
  primaryAction?: ReactNode;
  overlays?: ReactNode;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onAdd?: () => void;
  onRetry: () => void;
  onRoute: (next: Partial<VendorRoute>, replace?: boolean) => void;
}) {
  const narrow = useIsNarrow();
  const compact = useIsCompact();
  const allTabId = useId();
  const subTabId = useId();
  const panelId = useId();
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

  const narrowColumns: TableColumn<Vendor>[] = [{
    key: "vendor",
    header: "Vendor",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (vendor) => (
      <ItemLines
        lead={rowLead(vendor)}
        supporting={(
          <InlineFacts
            items={[
              personInSentence(vendor.owner),
              vendor.tier ? `${tierLabels[vendor.tier]} tier` : "No tier",
            ]}
          />
        )}
      >
        <InlineFacts
          tone="body"
          items={[
            <VendorStatusText key="status" status={vendor.status} />,
            <ReviewDue key="review" vendor={vendor} prefix="Next review" />,
            vendor.certificateExpiresOn ? <CertificateText key="cert" vendor={vendor} /> : false,
          ]}
        />
      </ItemLines>
    ),
  }];

  // Below 1024 px (tablet, e.g. 768 px), fold Owner and Tier into Vendor's supporting line so Status,
  // Next review, and Certificate stay legible with zero horizontal overflow; all proportional columns
  // set minWidth: 0 so they never force the table wider than its container.
  const columns: TableColumn<Vendor>[] = compact
    ? [
      {
        key: "vendor",
        header: "Vendor",
        width: proportional(2.2, { minWidth: 0 }),
        renderCell: (vendor) => (
          <ItemLines
            lead={rowLead(vendor)}
            supporting={(
              <InlineFacts
                items={[
                  personInSentence(vendor.owner),
                  vendor.tier ? `${tierLabels[vendor.tier]} tier` : "No tier",
                ]}
              />
            )}
          />
        ),
      },
      { key: "status", header: "Status", width: proportional(1, { minWidth: 0 }), renderCell: (vendor) => <VendorStatusText status={vendor.status} /> },
      { key: "review", header: "Next review", width: proportional(1.4, { minWidth: 0 }), renderCell: (vendor) => <ReviewDue vendor={vendor} /> },
      { key: "certificate", header: "Certificate", width: proportional(1.4, { minWidth: 0 }), renderCell: (vendor) => <CertificateText vendor={vendor} /> },
    ]
    : [
      {
        key: "vendor",
        header: "Vendor",
        width: proportional(2, { minWidth: 0 }),
        renderCell: (vendor) => (
          <ItemLines
            lead={rowLead(vendor)}
            supporting={vendor.service}
          />
        ),
      },
      { key: "owner", header: "Owner", width: proportional(1.1, { minWidth: 0 }), renderCell: (vendor) => <VendorOwner vendor={vendor} /> },
      { key: "status", header: "Status", width: proportional(1, { minWidth: 0 }), renderCell: (vendor) => <VendorStatusText status={vendor.status} /> },
      {
        key: "tier",
        header: "Tier",
        width: proportional(0.9, { minWidth: 0 }),
        renderCell: (vendor) => (
          <Text color={vendor.tier ? undefined : "secondary"}>{vendor.tier ? tierLabels[vendor.tier] : "No tier"}</Text>
        ),
      },
      { key: "review", header: "Next review", width: proportional(1.35, { minWidth: 0 }), renderCell: (vendor) => <ReviewDue vendor={vendor} /> },
      { key: "certificate", header: "Certificate", width: proportional(1.45, { minWidth: 0 }), renderCell: (vendor) => <CertificateText vendor={vendor} /> },
    ];

  const showListChrome = hasFilters
    || Boolean(route.before)
    || Boolean(page && (page.total > 0 || vendors.length > 0));
  const countText = page ? `${vendors.length} of ${page.total} ${noun} · newest first` : undefined;

  const tabs = (
    <TabList
      role="tablist"
      value={route.view}
      onChange={(value) => {
        const nextView = value === "subprocessors" ? "subprocessors" : "all";
        updateListRoute({
          view: nextView,
          ...(nextView === "subprocessors" ? { status: [] } : {}),
          before: null,
          peekId: null,
        });
      }}
      aria-label="Vendor lists"
    >
      <Tab id={allTabId} value="all" label="All vendors" panelId={panelId} />
      <Tab id={subTabId} value="subprocessors" label="Subprocessors" panelId={panelId} />
    </TabList>
  );

  const toolbar = (
    <FilterBar label="Filter vendors" count={countText}>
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
          placeholder="Any status"
          hasClear
          value={route.status}
          options={VENDOR_STATUSES.map((status) => ({ value: status, label: statusLabels[status] }))}
          onChange={(values) => updateListRoute({ status: values as VendorStatus[], before: null })}
        />
      )}
      <MultiSelector
        label="Tier"
        isLabelHidden
        placeholder="Any tier"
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
        placeholder="Any owner"
        hasClear
        value={route.owner}
        options={ownerOptions}
        onChange={(values) => updateListRoute({ owner: values, before: null })}
      />
    </FilterBar>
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
      description={description}
      primaryAction={primaryAction}
      tabs={tabs}
      notice={notice}
      overlays={overlays}
    >
      <ContentStack id={panelId} role="tabpanel" aria-labelledby={route.view === "subprocessors" ? subTabId : allTabId}>
        {showListChrome && toolbar}
        {route.view === "subprocessors" && showListChrome && (
          <Text color="secondary">
            Vendors marked as subprocessors that are in use, for publication and the records of processing.
          </Text>
        )}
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
            narrowColumns={narrowColumns}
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
            actions={route.view !== "subprocessors" && canManage && onAdd
              ? <Button label="Add vendor" variant="secondary" onClick={onAdd} />
              : undefined}
          />
        )}
      </ContentStack>
    </Page>
  );
}
