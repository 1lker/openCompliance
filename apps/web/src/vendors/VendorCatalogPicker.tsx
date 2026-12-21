import { useTranslation } from "react-i18next";
import { Typeahead, TypeaheadItem, type SearchableItem, type SearchSource } from "@astryxdesign/core/Typeahead";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { PageFailure } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { meets, READ_VENDOR_CATALOG_REQUIRES } from "../workspace-session/capabilities";
import { catalogMark, categoryLabels, searchCatalog } from "./catalog";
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
export function VendorCatalogPicker({ access, pick, isDisabled, linking = false }: {
  access: WorkspaceAccess;
  pick: CatalogPick;
  isDisabled: boolean;
  /** Links a vendor already on the register instead of starting a new one. */
  linking?: boolean;
}) {
  const { t: tVendor } = useTranslation("vendors");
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
      <PageFailure
        kind="load"
        title={tVendor("catalogLoadFailed")}
        isRetrying={read.isFetching}
        onRetry={() => { void read.refetch(); }}
      />
    );
  }
  return (
    <Typeahead<CatalogItem>
      label={tVendor(linking ? "linkToACatalogVendor" : "startFromACatalogVendor")}
      isOptional
      placeholder={vendors ? tVendor("searchTheCatalog") : tVendor("loadingTheCatalog")}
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
      emptySearchText={tVendor("noCatalogMatch")}
      status={pick.failed ? { type: "error", message: tVendor("catalogCheckFailed", { name: pick.failed.name }) }
        : pick.taken ? { type: "error", message: tVendor("catalogAlreadyLinked", { catalog: pick.taken.vendor.name, name: pick.taken.existing.name }) }
          : undefined}
      renderItem={(item) => {
        const vendor = byId.get(item.id);
        const mark = vendor ? catalogMark(vendor) : null;
        const option = <TypeaheadItem item={item} description={vendor ? categoryLabels[vendor.category] : undefined} />;
        return mark ? <Mark kind={mark.kind} id={mark.id} lazy>{option}</Mark> : option;
      }}
    />
  );
}
