import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiError } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import type { VendorRoute } from "./route";
import { listVendors, loadVendor, VendorApiError, type VendorDetail, type VendorPage } from "./transport";

export type Loaded<T> =
  | { status: "loading"; data: T | null }
  | { status: "ready"; data: T }
  | { status: "failed"; data: T | null }
  | { status: "missing"; data: null };

/** A signed-out or refused read goes through the session's one sign-in and refusal path, never a retryable failure. */
function settle<T>(failure: unknown, previous: T | null, onAccessChange: (error?: ApiError) => void): Loaded<T> {
  if (failure instanceof VendorApiError && (failure.status === 401 || failure.status === 403)) {
    onAccessChange(failure);
    return { status: "loading", data: previous };
  }
  if (failure instanceof VendorApiError && failure.status === 404) return { status: "missing", data: null };
  return { status: "failed", data: previous };
}

/** The register page and the open record, both read from the URL route; the last good result survives a failed refresh. */
export function useVendors(route: VendorRoute, onAccessChange: (error?: ApiError) => void) {
  const [page, setPage] = useState<Loaded<VendorPage>>({ status: "loading", data: null });
  const [detail, setDetail] = useState<Loaded<VendorDetail>>({ status: "loading", data: null });
  const [generation, setGeneration] = useState(0);
  const pageRef = useRef<VendorPage | null>(null);
  const detailRef = useRef<VendorDetail | null>(null);
  const moreRef = useRef<AbortController | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const { view, search, vendorId } = route;

  useEffect(() => {
    if (vendorId !== null) return;
    const controller = new AbortController();
    moreRef.current?.abort();
    setPage({ status: "loading", data: pageRef.current });
    listVendors({ view, search }, null, controller.signal).then((data) => {
      pageRef.current = data;
      setPage({ status: "ready", data });
    }, (failure: unknown) => {
      if (controller.signal.aborted) return;
      setPage(settle(failure, pageRef.current, onAccessChange));
    });
    return () => controller.abort();
  }, [view, search, vendorId, generation, onAccessChange]);

  useEffect(() => {
    if (vendorId === null) return;
    // A link whose vendor ID cannot name a vendor reads as not found, and is never sent.
    if (!isProgramRecordId(vendorId)) {
      setDetail({ status: "missing", data: null });
      return;
    }
    const controller = new AbortController();
    const previous = detailRef.current?.vendor.id === vendorId ? detailRef.current : null;
    setDetail({ status: "loading", data: previous });
    loadVendor(vendorId, controller.signal).then((data) => {
      detailRef.current = data;
      setDetail({ status: "ready", data });
    }, (failure: unknown) => {
      if (controller.signal.aborted) return;
      // A link whose vendor ID the server refuses as malformed names no vendor: it reads as not found, not as a failure to retry.
      setDetail(failure instanceof VendorApiError && failure.status === 400
        ? { status: "missing", data: null }
        : settle(failure, previous, onAccessChange));
    });
    return () => controller.abort();
  }, [vendorId, generation, onAccessChange]);

  const reload = useCallback(() => setGeneration((value) => value + 1), []);

  /** Appends the next page of the same list; a new list or search cancels it. */
  const more = useCallback(() => {
    const current = pageRef.current;
    if (!current?.nextBefore || moreRef.current) return;
    const controller = new AbortController();
    moreRef.current = controller;
    setLoadingMore(true);
    listVendors({ view, search }, current.nextBefore, controller.signal).then((next) => {
      const merged = { ...next, vendors: [...current.vendors, ...next.vendors] };
      pageRef.current = merged;
      setPage({ status: "ready", data: merged });
    }, (failure: unknown) => {
      if (!controller.signal.aborted) setPage(settle(failure, pageRef.current, onAccessChange));
    }).finally(() => {
      if (moreRef.current === controller) moreRef.current = null;
      setLoadingMore(false);
    });
  }, [view, search, onAccessChange]);

  return { page, detail, reload, more, loadingMore };
}
