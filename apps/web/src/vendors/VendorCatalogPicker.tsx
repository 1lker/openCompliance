import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Typeahead, TypeaheadItem, type SearchableItem, type SearchSource } from "@astryxdesign/core/Typeahead";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { meets, READ_VENDOR_CATALOG_REQUIRES } from "../workspace-session/capabilities";
import { categoryLabels, searchCatalog } from "./catalog";
import { catalogQuery } from "./queries";
import type { CatalogPick } from "./useCatalogPick";
import type { CatalogVendor } from "./transport";

type CatalogItem = SearchableItem;

/** The menu shows every vendor the search finds: the catalog is one bounded list and no match is dropped unseen. */
const EVERY_RESULT = Number.POSITIVE_INFINITY;

const toItem = (vendor: CatalogVendor): CatalogItem => ({ id: vendor.id, label: vendor.name });

/**
 * A 404 means the server has no catalog to give: nothing to offer, and the form works without it. A 403 hands the
 * view to the shared refusal ("View unavailable"); it is counted here too, so the picker never offers a Retry first.
 */
function isRefused(failure: unknown): boolean {
  return failure instanceof ApiError && (failure.status === 403 || failure.status === 404);
}

/**
 * Picks a vendor from the starter catalog (DESIGN.md pattern 9, the record choice of 5.1 `RecordSelect`): an
 * Astryx `Typeahead` that lists the catalog on focus and filters it as the operator types. It is offered only to a
 * member the catalog read admits, and it stays out of the way where the catalog cannot be read.
 */
export function VendorCatalogPicker({ access, pick, isDisabled }: {
  access: WorkspaceAccess;
  pick: CatalogPick;
  isDisabled: boolean;
}) {
  const allowed = meets(access, READ_VENDOR_CATALOG_REQUIRES);
  const read = useQuery({ ...catalogQuery(access), enabled: allowed });
  const vendors = read.data?.vendors;
  const byId = useMemo(() => new Map((vendors ?? []).map((vendor) => [vendor.id, vendor])), [vendors]);
  const source = useMemo<SearchSource<CatalogItem>>(() => {
    const find = (query: string) => searchCatalog(vendors ?? [], query).map(toItem);
    return { search: find, bootstrap: () => find("") };
  }, [vendors]);

  // The vendor being checked shows as soon as it is picked; once the check ends the vendor chosen before it shows again unless the pick took its place.
  const shown = pick.pending ?? pick.chosen;

  if (!allowed || isRefused(read.error)) return null;
  if (read.isError) {
    return (
      <Banner status="error" role="alert" title="The vendor catalog could not be loaded."
        endContent={<Button label="Retry" variant="secondary" isLoading={read.isFetching} onClick={() => { void read.refetch(); }} />} />
    );
  }
  return (
    <VStack gap={2} hAlign="stretch">
      <Typeahead<CatalogItem>
        label="Start from a catalog vendor"
        isOptional
        description="Fills in the name, legal entity, service, country and links. You can change anything it fills in."
        placeholder={vendors ? "Search the catalog" : "Loading the catalog"}
        searchSource={source}
        value={shown ? toItem(shown) : null}
        onChange={(item) => {
          const vendor = item ? byId.get(item.id) : undefined;
          if (vendor) pick.choose(vendor);
          else pick.clear();
        }}
        hasEntriesOnFocus
        hasClear
        maxMenuItems={EVERY_RESULT}
        startIcon="search"
        isDisabled={isDisabled || !vendors || pick.checking}
        emptySearchText="No catalog vendor matches this search"
        status={pick.failed ? { type: "error", message: `The register could not be checked for ${pick.failed.name}. Pick it again.` } : undefined}
        renderItem={(item) => {
          const vendor = byId.get(item.id);
          return <TypeaheadItem item={item} description={vendor ? categoryLabels[vendor.category] : undefined} />;
        }}
      />
    </VStack>
  );
}
