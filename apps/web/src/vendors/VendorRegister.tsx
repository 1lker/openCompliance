import { Button } from "@astryxdesign/core/Button";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import { PageHeaderActions, PageHeaderDescription } from "../ui/PageHeader";
import { WorkspacePending } from "../WorkspaceFeedback";
import { buildVendorSearch, parseVendorRoute, type VendorRoute } from "./route";
import { useVendors } from "./useVendors";
import {
  ApproveDrawer,
  OffboardDrawer,
  ReviewDrawer,
  StartUseDrawer,
  TierDrawer,
  VendorFormDrawer,
  type VendorTask,
} from "./VendorDrawers";
import { VendorList } from "./VendorList";
import { VendorPeek } from "./VendorPeek";
import { VendorRecord } from "./VendorRecord";

const VENDORS_DESCRIPTION = "The vendors you depend on, how critical each one is, and when each review is due.";
const TOUCH_CONTROLS_QUERY = "(width < 64rem)";

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

export default function VendorRegister({
  access,
  search,
  verifyingNavigation = false,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation?: boolean;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  // Wait for the initial session check before reading vendors, then keep the register mounted across in-view URL changes.
  const verifiedRef = useRef(!verifyingNavigation);
  if (!verifyingNavigation) verifiedRef.current = true;
  const verified = verifiedRef.current;
  const route = useMemo(() => parseVendorRoute(search), [search]);
  const vm = useVendors(verified ? route : null, onAccessChange);
  const [task, setTask] = useState<VendorTask | null>(null);
  const toast = useActionToast();
  const touch = useMediaQuery(TOUCH_CONTROLS_QUERY);
  const operator = access.role === "operator";
  const navigate = (next: Partial<VendorRoute>, replace = false) =>
    onNavigateSearch(buildVendorSearch({ ...route, ...next }), { replace, settled: replace });

  if (!verified) return <WorkspacePending view="vendors" />;

  const openId = route.vendorId ?? route.peekId;
  const detail = openId !== null && vm.detail.data?.vendor.id === openId ? vm.detail.data : null;

  function saved(message: string, vendorId?: string) {
    setTask(null);
    toast.done(message);
    if (vendorId && vendorId !== route.vendorId && vendorId !== route.peekId) {
      navigate({ vendorId, peekId: null, tab: "reviews" });
    } else {
      vm.reload();
    }
  }

  const drawer = task && (() => {
    const props = { access, onClose: () => setTask(null), onAccessChange };
    if (task === "add") {
      return (
        <VendorFormDrawer {...props} vendor={null} onSaved={(id, message) => saved(message, id)}
          onOpenExisting={(existing) => saved(`${existing.name} is already in the register.`, existing.id)} />
      );
    }
    if (!detail) return null;
    const vendor = detail.vendor;
    const done = (message: string) => saved(message);
    switch (task) {
      case "edit": return <VendorFormDrawer {...props} vendor={vendor} onSaved={(_, message) => done(message)} />;
      case "tier": return <TierDrawer {...props} vendor={vendor} tiering={detail.tiering} onSaved={done} />;
      case "approve": return <ApproveDrawer {...props} vendor={vendor} today={todayUtc()} onSaved={done} />;
      case "use": return <StartUseDrawer {...props} vendor={vendor} onSaved={done} />;
      case "review": return (
        <ReviewDrawer {...props} vendor={vendor} rule={detail.tiering.tiers.find((rule) => rule.id === vendor.tier)}
          today={todayUtc()} onSaved={done} />
      );
      case "offboard": return <OffboardDrawer {...props} vendor={vendor} today={todayUtc()} onSaved={done} />;
      default: return null;
    }
  })();

  // Any vendor link opens the record, so one that names no vendor says so instead of showing the list.
  if (route.vendorId !== null) {
    return (
      <SizeProvider value="lg">
        <VendorRecord
          route={route}
          state={vm.detail}
          access={access}
          onTask={setTask}
          onRetry={vm.reload}
          onSaved={(message) => saved(message)}
          onBack={() => navigate({ vendorId: null, peekId: null })}
          onTab={(tab) => navigate({ tab }, true)}
          onAccessChange={onAccessChange}
        />
        {drawer}
      </SizeProvider>
    );
  }

  const vendors = vm.page.data?.vendors ?? [];
  const peekIndex = route.peekId ? vendors.findIndex((vendor) => vendor.id === route.peekId) : -1;
  const peekSummary = peekIndex >= 0 ? vendors[peekIndex]! : null;
  const previousPeekId = peekIndex > 0 ? vendors[peekIndex - 1]!.id : null;
  const nextPeekId = peekIndex >= 0 && peekIndex + 1 < vendors.length ? vendors[peekIndex + 1]!.id : null;

  return (
    <>
      <PageHeaderDescription>{VENDORS_DESCRIPTION}</PageHeaderDescription>
      {operator && (
        <PageHeaderActions>
          <Button id="add-vendor" label="Add vendor" variant="primary" onClick={() => setTask("add")} />
        </PageHeaderActions>
      )}
      <SizeProvider value={touch ? "lg" : null}>
        <VendorList
          route={route}
          state={vm.page}
          operator={operator}
          onRetry={vm.reload}
          onAdd={() => setTask("add")}
          onRoute={navigate}
        />
      </SizeProvider>
      {route.peekId !== null && !task && (
        <VendorPeek
          route={route}
          summary={peekSummary}
          state={vm.detail}
          operator={operator}
          previousId={previousPeekId}
          nextId={nextPeekId}
          onClose={() => navigate({ peekId: null }, true)}
          onStep={(peekId) => navigate({ peekId }, true)}
          onRetry={vm.reload}
          onTask={setTask}
        />
      )}
      {drawer}
    </>
  );
}
