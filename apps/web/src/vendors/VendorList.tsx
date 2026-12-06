import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useMemo } from "react";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { personInSentence } from "../program-scope/ScopeRecords";
import { personName } from "../ui/personName";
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
  operator,
  onRetry,
  onAdd,
  onRoute,
}: {
  route: VendorRoute;
  state: Loaded<VendorPage>;
  operator: boolean;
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

  const columns: TableColumn<Vendor>[] = narrow ? [{
    key: "vendor",
    header: "Vendor",
    renderCell: (vendor) => (
      <VStack gap={1}>
        <Link href={rowHref(vendor)} aria-current={route.peekId === vendor.id ? "true" : undefined}>
          {vendor.name}
        </Link>
        <Text type="supporting" color="secondary">
          {[personInSentence(vendor.owner), vendor.tier ? `${tierLabels[vendor.tier]} tier` : "No tier"].join(" · ")}
        </Text>
        <HStack gap={3} wrap="wrap" vAlign="center">
          <VendorStatusText status={vendor.status} />
          <ReviewDue vendor={vendor} prefix="Next review" />
        </HStack>
      </VStack>
    ),
  }] : [
    {
      key: "vendor",
      header: "Vendor",
      width: proportional(2),
      renderCell: (vendor) => (
        <VStack gap={0.5}>
          <Link href={rowHref(vendor)} aria-current={route.peekId === vendor.id ? "true" : undefined}>
            {vendor.name}
          </Link>
          <Text type="supporting" color="secondary">{vendor.service}</Text>
        </VStack>
      ),
    },
    { key: "owner", header: "Owner", width: proportional(1.2), renderCell: (vendor) => <VendorOwner vendor={vendor} /> },
    { key: "status", header: "Status", width: proportional(1), renderCell: (vendor) => <VendorStatusText status={vendor.status} /> },
    { key: "tier", header: "Tier", width: proportional(0.7), renderCell: (vendor) => <Text>{vendor.tier ? tierLabels[vendor.tier] : "No tier"}</Text> },
    { key: "review", header: "Next review", width: proportional(1.25), renderCell: (vendor) => <ReviewDue vendor={vendor} /> },
    { key: "certificate", header: "Certificate", width: proportional(1.25), renderCell: (vendor) => <CertificateText vendor={vendor} /> },
  ];

  const countText = page ? `${vendors.length} of ${page.total} ${noun} · newest first` : undefined;

  return (
    <VStack gap={4}>
      <TabList
        role="tablist"
        value={route.view}
        onChange={(value) => onRoute({ view: value === "subprocessors" ? "subprocessors" : "all", before: null, peekId: null }, true)}
        hasDivider
        aria-label="Vendor lists"
      >
        <Tab id={allTabId} value="all" label="All vendors" panelId={panelId} />
        <Tab id={subTabId} value="subprocessors" label="Subprocessors" panelId={panelId} />
      </TabList>
      <VStack id={panelId} role="tabpanel" aria-labelledby={route.view === "subprocessors" ? subTabId : allTabId} gap={4}>
        <HStack gap={3} wrap="wrap" vAlign="center" justify="between">
          <HStack gap={2} wrap="wrap" vAlign="center">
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
          </HStack>
          {countText && (
            <Text type="supporting" color="secondary" aria-live="polite">
              {countText}
            </Text>
          )}
        </HStack>
        {route.view === "subprocessors" && (
          <Text type="supporting" color="secondary">
            Vendors marked as subprocessors that are in use, for publication and the records of processing.
          </Text>
        )}
        {state.status === "failed" && (
          <Banner
            status="error"
            role="alert"
            title={page ? "Vendors could not be refreshed." : "Vendors could not be loaded."}
            description={page ? "Showing the last loaded list." : undefined}
            endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
          />
        )}
        {!page && state.status === "loading" ? (
          <VStack gap={2} aria-busy="true" aria-label="Loading vendors">
            {[0, 1, 2].map((row) => <Skeleton key={row} height="var(--spacing-11)" />)}
          </VStack>
        ) : vendors.length > 0 ? (
          <VStack gap={3}>
            <Table
              aria-label={route.view === "subprocessors" ? "Subprocessors" : "Vendors"}
              aria-busy={state.status === "loading"}
              data={vendors}
              idKey="id"
              density="compact"
              dividers="rows"
              hasHover
              verticalAlign="middle"
              columns={columns}
            />
            {(route.before || nextBefore) && (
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
            )}
          </VStack>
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
              : operator ? "Add the vendors you depend on." : "Vendors selected in your audit engagements appear here."}
            actions={operator && route.view === "all"
              ? <Button label="Add vendor" variant="secondary" onClick={onAdd} />
              : undefined}
          />
        )}
      </VStack>
    </VStack>
  );
}
