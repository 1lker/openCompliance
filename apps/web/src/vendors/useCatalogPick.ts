import { useEffect, useRef, useState } from "react";
import { ApiError } from "../api";
import { catalogFill, findLinkedVendor, findRegisteredVendor } from "./catalog";
import type { CatalogVendor, Vendor } from "./transport";

/** What a pick puts in the form: the catalog vendor's name, service, legal entity and links and, when it names one, its country. */
export type CatalogFill = ReturnType<typeof catalogFill>;

/**
 * The vendor the operator picked from the starter catalog. A pick first asks the register whether that vendor is
 * already on it: if so the register's vendor is opened, and otherwise the form is filled. Until a pick has passed that
 * check, the vendor picked before it stays chosen, with the form as that pick filled it. A failed check fills nothing
 * and says so, so the operator can pick again or fill the form by hand; a session that ended or a member the register
 * now refuses goes to the shared sign-in and refusal path instead.
 */
export function useCatalogPick({ onAccessChange, onFill, onOpenExisting, linkingVendorId }: {
  onAccessChange: (error?: ApiError) => void;
  onFill: (fill: CatalogFill, vendor: CatalogVendor) => void;
  onOpenExisting: (vendor: Vendor) => void;
  /**
   * The register's vendor being linked to its catalog vendor, when the pick links one instead of adding one. The pick
   * then asks only whether another vendor on the register is already linked to it, and refuses it if so.
   */
  linkingVendorId?: string;
}) {
  // The vendor whose details the form was filled with.
  const [chosen, setChosen] = useState<CatalogVendor | null>(null);
  // The vendor whose register check is running, and the one whose check failed.
  const [pending, setPending] = useState<CatalogVendor | null>(null);
  const [failed, setFailed] = useState<CatalogVendor | null>(null);
  // The catalog vendor another vendor on the register is already linked to, with that vendor.
  const [taken, setTaken] = useState<{ vendor: CatalogVendor; existing: Vendor } | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  function choose(vendor: CatalogVendor) {
    controller.current?.abort();
    const own = new AbortController();
    controller.current = own;
    setPending(vendor);
    setFailed(null);
    setTaken(null);
    const check = linkingVendorId === undefined
      ? findRegisteredVendor(vendor, own.signal)
      : findLinkedVendor(vendor.id, linkingVendorId, own.signal);
    void check.then(
      (existing) => {
        if (own.signal.aborted) return;
        setPending(null);
        if (existing && linkingVendorId !== undefined) {
          // A refused pick leaves no catalog vendor chosen, so saving never links one the picker no longer shows.
          setChosen(null);
          setTaken({ vendor, existing });
          return;
        }
        if (existing) {
          onOpenExisting(existing);
          return;
        }
        setChosen(vendor);
        onFill(catalogFill(vendor), vendor);
      },
      (failure: unknown) => {
        if (own.signal.aborted) return;
        setPending(null);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAccessChange(failure);
          return;
        }
        setFailed(vendor);
      },
    );
  }

  function clear() {
    controller.current?.abort();
    setPending(null);
    setChosen(null);
    setFailed(null);
    setTaken(null);
  }

  return { chosen, pending, checking: pending !== null, failed, taken, choose, clear };
}

export type CatalogPick = ReturnType<typeof useCatalogPick>;
