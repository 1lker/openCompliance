import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ViewTabs } from "../ui/layout";
import { TabCount } from "../ui/layout/TabCount";
import { reachesSection } from "../workspace-session/capabilities";
import { vendorSuggestionsQuery } from "./queries";
import { vendorListHref, type VendorListView, type VendorRoute } from "./route";

const VIEWS: readonly VendorListView[] = ["all", "subprocessors", "suggested"];

/** What a tab's list opens with: its first page, without the status filter the subprocessors' list has no use for. */
function viewRoute(route: VendorRoute, view: VendorListView): Partial<VendorRoute> {
  return { view, status: view === "subprocessors" ? [] : route.status, page: 1, peekId: null };
}

/** The Vendors page's lists. The suggestions, with how many wait, show only to a member who may add a vendor. */
export function VendorTabs({ access, route, onRoute, end }: {
  access: WorkspaceAccess;
  route: VendorRoute;
  onRoute: (next: Partial<VendorRoute>) => void;
  end?: ReactNode;
}) {
  const { t } = useTranslation("vendors");
  const canAdd = reachesSection(access, "manageVendors");
  const waiting = useQuery({ ...vendorSuggestionsQuery(access), enabled: canAdd }).data?.suggestions.length;
  const labels: Record<VendorListView, string> = {
    all: t("allVendors"),
    subprocessors: t("subprocessors"),
    suggested: t("suggestions.tab"),
  };
  return (
    <ViewTabs
      label={t("vendorLists")}
      tabs={VIEWS.filter((view) => view !== "suggested" || canAdd).map((view) => ({
        id: view,
        label: labels[view],
        href: vendorListHref(route, viewRoute(route, view)),
        endContent: view === "suggested" && waiting ? <TabCount value={waiting} /> : undefined,
      }))}
      currentId={route.view}
      onSelect={(id) => onRoute(viewRoute(route, VIEWS.find((view) => view === id) ?? "all"))}
      end={end}
    />
  );
}
