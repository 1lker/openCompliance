import { useCallback, useEffect, useRef, useState } from "react";
import { isProgramRecordId } from "../program-scope/transport";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import type { VendorRoute } from "./route";
import { listVendors, loadVendor, type Vendor, type VendorDetail, type VendorPage } from "./transport";

export type Loaded<T> =
  | { status: "loading"; data: T | null }
  | { status: "ready"; data: T }
  | { status: "failed"; data: T | null }
  | { status: "missing"; data: null };

/** A signed-out or refused read goes through the session's one sign-in and refusal path, never a retryable failure. */
function settle<T>(failure: unknown, previous: T | null, onAccessChange: (error?: ApiError) => void): Loaded<T> {
  if (isAuthError(failure)) {
    onAccessChange(failure);
    return { status: "loading", data: previous };
  }
  if (isNotFoundError(failure)) return { status: "missing", data: null };
  return { status: "failed", data: previous };
}

/**
 * The register page and the open record (full page or side peek), both read from the URL route.
 * The last good result survives a failed refresh so Retry keeps loaded rows on screen.
 */
export function useVendors(route: VendorRoute | null, onAccessChange: (error?: ApiError) => void) {
  const [page, setPage] = useState<Loaded<VendorPage>>({ status: "loading", data: null });
  const [detail, setDetail] = useState<{ id: string | null; state: Loaded<VendorDetail> }>({
    id: null,
    state: { status: "loading", data: null },
  });
  const [generation, setGeneration] = useState(0);
  const pageRef = useRef<VendorPage | null>(null);
  const detailRef = useRef<VendorDetail | null>(null);
  const view = route?.view ?? "all";
  const search = route?.search ?? "";
  const statusKey = route && route.view !== "subprocessors" ? route.status.join(",") : "";
  const tierKey = route ? route.tier.join(",") : "";
  const ownerKey = route ? route.owner.join(",") : "";
  const sort = route?.sort ?? "newest";
  const before = route?.before ?? null;
  const pageNumber = route?.page ?? 1;
  const vendorId = route ? route.vendorId : null;
  const activeDetailId = route ? (route.vendorId ?? route.peekId) : null;
  const enabled = route !== null;

  useEffect(() => {
    if (!enabled || vendorId !== null) return;
    const controller = new AbortController();
    const statuses = statusKey ? statusKey.split(",") as VendorRoute["status"] : [];
    const tiers = tierKey ? tierKey.split(",") as VendorRoute["tier"] : [];
    const owners = ownerKey ? ownerKey.split(",") : [];
    setPage({ status: "loading", data: pageRef.current });
    listVendors({ view, search, status: statuses, tier: tiers, owner: owners, sort }, before, controller.signal, pageNumber).then((data) => {
      pageRef.current = data;
      setPage({ status: "ready", data });
    }, (failure: unknown) => {
      if (controller.signal.aborted) return;
      setPage(settle(failure, pageRef.current, onAccessChange));
    });
    return () => controller.abort();
  }, [enabled, view, search, statusKey, tierKey, ownerKey, sort, before, pageNumber, vendorId, generation, onAccessChange]);

  useEffect(() => {
    if (!enabled || activeDetailId === null) return;
    // A link whose vendor ID cannot name a vendor reads as not found, and is never sent.
    if (!isProgramRecordId(activeDetailId)) {
      setDetail({ id: activeDetailId, state: { status: "missing", data: null } });
      return;
    }
    const controller = new AbortController();
    const previous = detailRef.current?.vendor.id === activeDetailId ? detailRef.current : null;
    setDetail({ id: activeDetailId, state: { status: "loading", data: previous } });
    loadVendor(activeDetailId, controller.signal).then((data) => {
      detailRef.current = data;
      setDetail({ id: activeDetailId, state: { status: "ready", data } });
    }, (failure: unknown) => {
      if (controller.signal.aborted) return;
      // A link whose vendor ID the server refuses as malformed names no vendor: it reads as not found, not as a failure to retry.
      const next: Loaded<VendorDetail> = failure instanceof ApiError && failure.status === 400
        ? { status: "missing", data: null }
        : settle(failure, previous, onAccessChange);
      if (next.status === "missing" && detailRef.current?.vendor.id === activeDetailId) {
        detailRef.current = null;
      }
      setDetail({ id: activeDetailId, state: next });
    });
    return () => controller.abort();
  }, [enabled, activeDetailId, generation, onAccessChange]);

  const applyVendor = useCallback((updated: Vendor) => {
    if (detailRef.current?.vendor.id === updated.id) {
      const revisions = [
        updated,
        ...detailRef.current.revisions.filter(({ revision }) => revision !== updated.revision),
      ];
      const nextDetail: VendorDetail = { ...detailRef.current, vendor: updated, revisions };
      detailRef.current = nextDetail;
      setDetail((current) => (current.id === updated.id ? { id: updated.id, state: { status: "ready", data: nextDetail } } : current));
    }
    if (pageRef.current) {
      const hasRow = pageRef.current.vendors.some((item) => item.id === updated.id);
      if (hasRow) {
        const vendors = pageRef.current.vendors.map((item) => (item.id === updated.id ? updated : item));
        const owners = pageRef.current.owners
          ? pageRef.current.owners.some((owner) => owner.id === updated.owner.id)
            ? pageRef.current.owners
            : [...pageRef.current.owners, updated.owner]
          : undefined;
        const nextPage: VendorPage = { ...pageRef.current, vendors, ...(owners ? { owners } : {}) };
        pageRef.current = nextPage;
        setPage((current) => (current.data ? { ...current, data: nextPage } : current));
      }
    }
  }, []);

  const reload = useCallback(() => setGeneration((value) => value + 1), []);
  const currentDetail: Loaded<VendorDetail> = activeDetailId !== null && detail.id === activeDetailId
    ? detail.state
    : { status: "loading", data: null };

  return { page, detail: currentDetail, reload, applyVendor };
}
