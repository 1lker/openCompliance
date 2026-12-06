import { Button } from "@astryxdesign/core/Button";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { useRouter } from "@tanstack/react-router";
import { useLayoutEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { viewSearchForLocation } from "../routes/paths";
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
const PEEK_ORIGIN_STATE_KEY = "vendorPeekListSearch";

function isStateRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readPeekOrigin(): string | null {
  if (typeof window === "undefined") return null;
  const state = window.history.state;
  if (!isStateRecord(state)) return null;
  const origin = state[PEEK_ORIGIN_STATE_KEY];
  return typeof origin === "string" ? origin : null;
}

function writePeekOrigin(origin: string) {
  if (typeof window === "undefined") return;
  const current = window.history.state;
  if (isStateRecord(current) && current[PEEK_ORIGIN_STATE_KEY] === origin) return;
  const next: Record<string, unknown> = isStateRecord(current) ? { ...current, [PEEK_ORIGIN_STATE_KEY]: origin } : { [PEEK_ORIGIN_STATE_KEY]: origin };
  const url = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  window.history.replaceState(next, "", url);
}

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
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const router = useRouter();
  // Wait for the initial session check before reading vendors, and wait for session verification whenever
  // entering a vendor record so only one page heading renders and the record read waits for the session check,
  // while keeping VendorList mounted across settled in-view filter and tab updates.
  const verifiedRef = useRef(!verifyingNavigation);
  if (!verifyingNavigation) verifiedRef.current = true;
  const route = useMemo(() => parseVendorRoute(search), [search]);
  const waitingForSession = !verifiedRef.current || (route.vendorId !== null && verifyingNavigation);
  const listSearch = useMemo(() => buildVendorSearch({ ...route, vendorId: null, peekId: null, item: null }), [route]);
  const prevRouteRef = useRef<{ vendorId: string | null; peekId: string | null; listSearch: string } | null>(null);
  const peekOriginRef = useRef<string | null>(
    route.vendorId === null && route.peekId !== null ? readPeekOrigin() : null,
  );
  const steppingPeekRef = useRef(false);
  const closingPeekRef = useRef(false);
  const vm = useVendors(waitingForSession ? null : route, onAccessChange);
  const [task, setTask] = useState<VendorTask | null>(null);
  const toast = useActionToast();
  const touch = useMediaQuery(TOUCH_CONTROLS_QUERY);
  const operator = access.role === "operator";
  const navigate = (next: Partial<VendorRoute>, replace = false) =>
    onNavigateSearch(buildVendorSearch({ ...route, ...next }), { replace, settled: replace });

  // Track whether the open peek was pushed over the matching list entry so Escape/Close pops it without duplicating list history.
  useLayoutEffect(() => {
    closingPeekRef.current = false;
    const prev = prevRouteRef.current;
    if (route.vendorId === null && route.peekId !== null) {
      if (prev !== null && prev.vendorId === null && prev.peekId === null && prev.listSearch === listSearch) {
        peekOriginRef.current = listSearch;
      } else if (prev !== null && (prev.peekId !== route.peekId || prev.vendorId !== null || prev.listSearch !== listSearch)) {
        if (steppingPeekRef.current) {
          steppingPeekRef.current = false;
        } else {
          peekOriginRef.current = readPeekOrigin();
        }
      }
      const currentRoute = parseVendorRoute(viewSearchForLocation(window.location.pathname, window.location.search));
      if (currentRoute.vendorId === null && currentRoute.peekId === route.peekId && peekOriginRef.current === listSearch) {
        writePeekOrigin(listSearch);
      }
    } else {
      peekOriginRef.current = null;
      steppingPeekRef.current = false;
    }
    prevRouteRef.current = { vendorId: route.vendorId, peekId: route.peekId, listSearch };
  }, [route.vendorId, route.peekId, listSearch]);

  function closePeek() {
    if (closingPeekRef.current) return;
    const origin = peekOriginRef.current ?? readPeekOrigin();
    if (origin === listSearch) {
      closingPeekRef.current = true;
      router.history.back();
    } else {
      navigate({ peekId: null }, true);
    }
  }

  function stepPeek(peekId: string) {
    steppingPeekRef.current = true;
    navigate({ peekId }, true);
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
}
