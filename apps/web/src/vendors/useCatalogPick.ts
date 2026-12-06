import { useEffect, useRef, useState } from "react";
import { ApiError } from "../api";
import { catalogFill, findRegisteredVendor } from "./catalog";
import type { CatalogVendor, Vendor } from "./transport";

/** What a pick puts in the form: the catalog vendor's name, service, legal entity and links and, when it names one, its country. */
export type CatalogFill = ReturnType<typeof catalogFill>;

/**
 * The vendor the operator picked from the starter catalog. A pick first asks the register whether that vendor is
 * already on it: if so the register's vendor is opened, and otherwise the form is filled. A failed check fills
 * nothing and says so, so the operator can pick again or fill the form by hand; a session that ended or a member
 * the register now refuses goes to the shared sign-in and refusal path instead.
 */
export function useCatalogPick({ onAccessChange, onFill, onOpenExisting }: {
  onAccessChange: (error?: ApiError) => void;
  onFill: (fill: CatalogFill) => void;
  onOpenExisting: (vendor: Vendor) => void;
}) {
  const [chosen, setChosen] = useState<CatalogVendor | null>(null);
  const [checking, setChecking] = useState(false);
  const [failed, setFailed] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  function choose(vendor: CatalogVendor) {
    controller.current?.abort();
    const own = new AbortController();
    controller.current = own;
    setChosen(vendor);
    setChecking(true);
    setFailed(false);
    void findRegisteredVendor(vendor.name, own.signal).then(
      (existing) => {
        if (own.signal.aborted) return;
        setChecking(false);
        if (existing) {
          setChosen(null);
          onOpenExisting(existing);
          return;
        }
        onFill(catalogFill(vendor));
      },
      (failure: unknown) => {
        if (own.signal.aborted) return;
        setChecking(false);
        setChosen(null);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAccessChange(failure);
          return;
        }
        setFailed(true);
      },
    );
  }

  function clear() {
    controller.current?.abort();
    setChecking(false);
    setChosen(null);
    setFailed(false);
  }

  return { chosen, checking, failed, choose, clear };
}

export type CatalogPick = ReturnType<typeof useCatalogPick>;
