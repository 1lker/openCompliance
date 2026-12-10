import { Button } from "@astryxdesign/core/Button";
import { useMemo, useRef, useState, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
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

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

export default function VendorRegister({
  access,
  search,
  verifyingNavigation = false,
  onNavigate,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation?: boolean;
  onNavigate?: (event: MouseEvent) => void;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  // Wait for the initial session check before reading vendors, and wait for session verification whenever
  // entering a vendor record so only one page heading renders and the record read waits for the session check,
  // while keeping VendorList mounted across settled in-view filter and tab updates.
  const verifiedRef = useRef(!verifyingNavigation);
  if (!verifyingNavigation) verifiedRef.current = true;
  const route = useMemo(() => parseVendorRoute(search), [search]);
  const waitingForSession = !verifiedRef.current || (route.vendorId !== null && verifyingNavigation);
  const vm = useVendors(waitingForSession ? null : route, onAccessChange);
  const [task, setTask] = useState<VendorTask | null>(null);
  const toast = useActionToast();
  const canManage = reachesSection(access, "manageVendors");
  const canApprove = reachesSection(access, "approveVendor");
  const navigate = (next: Partial<VendorRoute>, replace = false) =>
    onNavigateSearch(buildVendorSearch({ ...route, ...next }), { replace, settled: replace });

  function closePeek() {
    onNavigateSearch(buildVendorSearch({ ...route, peekId: null }), { unwindPeek: true, settled: true });
  }

  function stepPeek(peekId: string) {
    onNavigateSearch(buildVendorSearch({ ...route, peekId }), { replace: true, settled: true });
  }

  if (waitingForSession) return <WorkspacePending view="vendors" />;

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
      if (!canManage) return null;
      return (
        <VendorFormDrawer {...props} vendor={null} onSaved={(id, message) => saved(message, id)}
          onOpenExisting={(existing) => saved(`${existing.name} is already in the register.`, existing.id)} />
      );
    }
    if (!detail) return null;
    const vendor = detail.vendor;
    const done = (message: string) => saved(message);
    switch (task) {
      case "edit": return canManage ? <VendorFormDrawer {...props} vendor={vendor} onSaved={(_, message) => done(message)} /> : null;
      case "tier": return canManage ? <TierDrawer {...props} vendor={vendor} tiering={detail.tiering} onSaved={done} /> : null;
      case "approve": return canApprove ? <ApproveDrawer {...props} vendor={vendor} today={todayUtc()} onSaved={done} /> : null;
      case "use": return canManage ? <StartUseDrawer {...props} vendor={vendor} onSaved={done} /> : null;
      case "review": return canManage ? (
        <ReviewDrawer {...props} vendor={vendor} rule={detail.tiering.tiers.find((rule) => rule.id === vendor.tier)}
          today={todayUtc()} onSaved={done} />
      ) : null;
      case "offboard": return canManage ? <OffboardDrawer {...props} vendor={vendor} today={todayUtc()} onSaved={done} /> : null;
      default: return null;
    }
  })();

  // Any vendor link opens the record, so one that names no vendor says so instead of showing the list.
  if (route.vendorId !== null) {
    return (
      <VendorRecord
        route={route}
        state={vm.detail}
        access={access}
        overlays={drawer}
        onTask={setTask}
        onRetry={vm.reload}
        onSaved={(message) => saved(message)}
        onBack={() => navigate({ vendorId: null, peekId: null })}
        onTab={(tab) => navigate({ tab }, true)}
        onAccessChange={onAccessChange}
      />
    );
  }

  const vendors = vm.page.data?.vendors ?? [];
  const peekIndex = route.peekId ? vendors.findIndex((vendor) => vendor.id === route.peekId) : -1;
  const peekSummary = peekIndex >= 0 ? vendors[peekIndex]! : null;
  const previousPeekId = peekIndex > 0 ? vendors[peekIndex - 1]!.id : null;
  const nextPeekId = peekIndex >= 0 && peekIndex + 1 < vendors.length ? vendors[peekIndex + 1]!.id : null;

  const overlays = (
    <>
      {route.peekId !== null && !task && (
        <VendorPeek
          route={route}
          summary={peekSummary}
          state={vm.detail}
          canManage={canManage}
          canApprove={canApprove}
          previousId={previousPeekId}
          nextId={nextPeekId}
          onClose={closePeek}
          onStep={stepPeek}
          onRetry={vm.reload}
          onTask={setTask}
          onNavigate={onNavigate}
        />
      )}
      {drawer}
    </>
  );

  return (
    <VendorList
      route={route}
      state={vm.page}
      canManage={canManage}
      isReviewer={access.role === "reviewer"}
      description={VENDORS_DESCRIPTION}
      primaryAction={canManage
        ? <Button id="add-vendor" label="Add vendor" variant="primary" onClick={() => setTask("add")} />
        : undefined}
      overlays={overlays}
      onRetry={vm.reload}
      onAdd={() => setTask("add")}
      onRoute={navigate}
    />
  );
}
