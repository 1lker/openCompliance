import { useTranslation } from "react-i18next";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { useCallback, useEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { sessionScopeKey } from "../shared/access";
import { PageFailure } from "../ui/layout";
import { listVendors } from "../vendors/transport";

export type ChosenVendor = { id: string; label: string };

/**
 * The vendors an engagement shares with its audit team: they read each one's record, reviews and
 * findings under Vendors. Mounted only once the operator opens the vendor choices, so the drawer
 * reads no vendors unless asked; every page is read so the list is whole.
 */
export function CreateEngagementVendors({ id, access, selected, disabled, canFit, onChange }: {
  id?: string;
  access: WorkspaceAccess;
  selected: readonly ChosenVendor[];
  disabled: boolean;
  /** Whether this many vendors still fit the engagement's selection limit. */
  canFit: (nextCount: number) => boolean;
  onChange: (next: ChosenVendor[]) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const read = useCallback(
    async (before: string | null, signal: AbortSignal) => {
      const page = await listVendors({ view: "all", search: "" }, before, signal);
      return { items: page.vendors, nextBefore: page.nextBefore };
    },
    [],
  );
  const vendors = usePagedRecordsQuery(["vendors", ...sessionScopeKey(access), "engagement-choices"], read);

  const cursor = vendors.page?.nextBefore ?? null;
  const load = useRef(vendors.load);
  load.current = vendors.load;
  useEffect(() => {
    if (cursor !== null && vendors.status === "ready" && !vendors.busy) void load.current(cursor);
  }, [cursor, vendors.status, vendors.busy]);

  const items = vendors.page?.items ?? [];
  const options = items.map((vendor) => ({ value: vendor.id, label: vendor.name }));
  const loading = vendors.status === "loading" && !vendors.page;
  const selectedIds = selected.map((vendor) => vendor.id);

  return (
    <>
      {vendors.status === "error" && (
        <PageFailure kind="load" title={auditT("vendorsCouldNotBeLoaded")} onRetry={() => void vendors.load(cursor)} />
      )}
      <MultiSelector
        triggerDisplay="labels"
        id={id}
        label={auditT("vendors")}
        labelTooltip={auditT("theAuditTeamReadsEachVendorSRecordReviews")}
        placeholder={loading ? auditT("loadingVendors") : vendors.page && options.length === 0 ? auditT("noVendorsInTheRegisterYet") : auditT("pickFromTheVendorRegister")}
        options={options}
        value={selectedIds}
        onChange={(nextIds) => {
          if (nextIds.length > selectedIds.length && !canFit(nextIds.length)) return;
          const loaded = new Map(items.map((vendor) => [vendor.id, vendor.name]));
          const known = new Map(selected.map((vendor) => [vendor.id, vendor.label]));
          onChange(nextIds.map((vendorId) => ({ id: vendorId, label: loaded.get(vendorId) ?? known.get(vendorId) ?? vendorId })));
        }}
        isOptional
        hasSearch
        isLoading={loading}
        isDisabled={disabled || loading || (options.length === 0 && selectedIds.length === 0)}
      />
    </>
  );
}
