import { hrefForViewSearch } from "../routes/paths";
import type { VendorView } from "./transport";

export type VendorTab = "reviews" | "details" | "history";

export interface VendorRoute {
  view: VendorView;
  search: string;
  vendorId: string | null;
  tab: VendorTab;
  /** The remediation item of a finding to bring into view on the reviews tab. */
  item: string | null;
}

const tabs: readonly VendorTab[] = ["reviews", "details", "history"];

/** The register's state lives in the URL: `?view=vendors&list=subprocessors&q=mail&vendor=12&tab=history`; `item=41` opens the reviews at that remediation item. */
export function parseVendorRoute(search: string): VendorRoute {
  const params = new URLSearchParams(search);
  const tab = params.get("tab");
  return {
    view: params.get("list") === "subprocessors" ? "subprocessors" : "all",
    search: params.get("q") ?? "",
    vendorId: params.get("vendor"),
    tab: tabs.includes(tab as VendorTab) ? tab as VendorTab : "reviews",
    item: params.get("item"),
  };
}

export function buildVendorSearch(route: VendorRoute): string {
  const params = new URLSearchParams({ view: "vendors" });
  if (route.view !== "all") params.set("list", route.view);
  if (route.search) params.set("q", route.search);
  if (route.vendorId) {
    params.set("vendor", route.vendorId);
    if (route.tab !== "reviews") params.set("tab", route.tab);
    else if (route.item) params.set("item", route.item);
  }
  return `?${params}`;
}

/** URL of one vendor record, or of one remediation item of its findings. */
export function vendorHref(id: string, item: string | null = null): string {
  return hrefForViewSearch(buildVendorSearch({ view: "all", search: "", vendorId: id, tab: "reviews", item }));
}
