import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useId, useMemo, type ReactNode } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { useIsNarrow } from "../ui/breakpoints";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  RegisterTable,
} from "../ui/layout";
import { personName } from "../ui/personName";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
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
  onRetry,
  onAdd,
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
  onRetry: () => void;
  onAdd: () => void;
  onRoute: (next: Partial<VendorRoute>, replace?: boolean) => void;
}) {
  const narrow = useIsNarrow();
  const allTabId = useId();
  const subTabId = useId();
  const panelId = useId();
  const page = state.data;
  const vendors = page?.vendors ?? [];
  const noun = route.view === "subprocessors" ? "subprocessors" : "vendors";
  const hasFilters = Boolean(route.search.trim())
    || route.status.length > 0
    || route.tier.length > 0
    || route.owner.length > 0;
  const pageNumber = route.before ? 2 : 1;
  const nextBefore = page?.nextBefore ?? null;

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

  const narrowColumns: TableColumn<Vendor>[] = [{
    key: "vendor",
    header: "Vendor",
    renderCell: (vendor) => (
      <ItemLines
        lead={(
          <Link href={rowHref(vendor)} aria-current={route.peekId === vendor.id ? "true" : undefined}>
            {vendor.name}
          </Link>
        )}
        supporting={(
          <InlineFacts
            items={[
              personInSentence(vendor.owner),
              vendor.tier ? `${tierLabels[vendor.tier]} tier` : "No tier",
            ]}
          />
        )}
      >
        <InlineRow>
          <VendorStatusText status={vendor.status} />
          <ReviewDue vendor={vendor} prefix="Next review" />
        </InlineRow>
      </ItemLines>
    ),
  }];

  const columns: TableColumn<Vendor>[] = [
    {
      key: "vendor",
      header: "Vendor",
      width: proportional(2),
      renderCell: (vendor) => (
        <ItemLines
          lead={(
            <Link href={rowHref(vendor)} aria-current={route.peekId === vendor.id ? "true" : undefined}>
              {vendor.name}
            </Link>
          )}
          supporting={vendor.service}
        />
      ),
    },
    { key: "owner", header: "Owner", width: proportional(1.1), renderCell: (vendor) => <VendorOwner vendor={vendor} /> },
    { key: "status", header: "Status", width: proportional(1), renderCell: (vendor) => <VendorStatusText status={vendor.status} /> },
    { key: "tier", header: "Tier", width: proportional(0.9), renderCell: (vendor) => <Text>{vendor.tier ? tierLabels[vendor.tier] : "No tier"}</Text> },
    { key: "review", header: "Next review", width: proportional(1.35), renderCell: (vendor) => <ReviewDue vendor={vendor} /> },
    { key: "certificate", header: "Certificate", width: proportional(1.45), renderCell: (vendor) => <CertificateText vendor={vendor} /> },
  ];

  const countText = page ? `${vendors.length} of ${page.total} ${noun} · newest first` : undefined;

  const tabs = (
    <TabList
      role="tablist"
      value={route.view}
      onChange={(value) => onRoute({ view: value === "subprocessors" ? "subprocessors" : "all", before: null, peekId: null }, true)}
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
        value={route.search}
        onChange={(value) => onRoute({ search: value, before: null }, true)}
      />
      <MultiSelector
        label="Status"
        isLabelHidden
        placeholder="Any status"
        hasClear
        value={route.status}
        options={VENDOR_STATUSES.map((status) => ({ value: status, label: statusLabels[status] }))}
        onChange={(values) => onRoute({ status: values as VendorStatus[], before: null }, true)}
      />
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
        onChange={(values) => onRoute({ tier: values as VendorTierFilter[], before: null }, true)}
      />
      <MultiSelector
        label="Owner"
        isLabelHidden
        placeholder="Any owner"
        hasClear
        value={route.owner}
        options={ownerOptions}
        onChange={(values) => onRoute({ owner: values, before: null }, true)}
      />
    </FilterBar>
  );

  const notice = state.status === "failed" ? (
    <Banner
      status="error"
      role="alert"
      title={page ? "Vendors could not be refreshed." : "Vendors could not be loaded."}
      description={page ? "Showing the last loaded list." : undefined}
      endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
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
        {toolbar}
        {route.view === "subprocessors" && (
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
                onClick={() => onRoute({ search: "", status: [], tier: [], owner: [], before: null }, true)}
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
                ? "Add the vendors you depend on."
                : isReviewer
                  ? "Vendors selected in your audit engagements appear here."
                  : "Vendors added to the register appear here."}
            actions={canManage && route.view === "all"
              ? <Button label="Add vendor" variant="secondary" onClick={onAdd} />
              : undefined}
          />
        )}
      </ContentStack>
    </Page>
  );
}
