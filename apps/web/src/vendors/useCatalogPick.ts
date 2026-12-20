import { useEffect, useRef, useState } from "react";
import { ApiError } from "../api";
import { catalogFill, findRegisteredVendor } from "./catalog";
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
export function useCatalogPick({ onAccessChange, onFill, onOpenExisting, checkRegister = true }: {
  onAccessChange: (error?: ApiError) => void;
  onFill: (fill: CatalogFill) => void;
  onOpenExisting: (vendor: Vendor) => void;
  /** Whether a pick first asks the register for the vendor. Linking a vendor already on it asks nothing. */
  checkRegister?: boolean;
}) {
  // The vendor whose details the form was filled with.
  const [chosen, setChosen] = useState<CatalogVendor | null>(null);
  // The vendor whose register check is running, and the one whose check failed.
  const [pending, setPending] = useState<CatalogVendor | null>(null);
  const [failed, setFailed] = useState<CatalogVendor | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  function choose(vendor: CatalogVendor) {
    controller.current?.abort();
    if (!checkRegister) {
      setFailed(null);
      setChosen(vendor);
      onFill(catalogFill(vendor));
      return;
    }
    const own = new AbortController();
    controller.current = own;
    setPending(vendor);
    setFailed(null);
    void findRegisteredVendor(vendor, own.signal).then(
      (existing) => {
        if (own.signal.aborted) return;
        setPending(null);
        if (existing) {
          onOpenExisting(existing);
          return;
        }
        setChosen(vendor);
        onFill(catalogFill(vendor));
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
  }

  return { chosen, pending, checking: pending !== null, failed, choose, clear };
}

export type CatalogPick = ReturnType<typeof useCatalogPick>;
