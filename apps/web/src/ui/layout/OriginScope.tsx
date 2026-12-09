import type { ReactNode } from "react";
import "./inner-nav.css";

/**
 * Portal-safe origin tag wrapper (`data-oc-origin`) for cross-area wayfinding links inside
 * portaled drawers and inline work-list rows (SPEC §6.1.1b). Uses `display: contents` so
 * parent flex/grid layout is unaffected while `linkEl.closest("[data-oc-origin]")` resolves.
 */
export function OriginScope({ origin, children }: { origin?: string; children: ReactNode }): ReactNode {
  if (!origin) return <>{children}</>;
  return (
    <div className="oc-origin-scope" data-oc-origin={origin}>
      {children}
    </div>
  );
}
