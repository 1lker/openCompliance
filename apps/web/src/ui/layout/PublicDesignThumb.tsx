import type { CSSProperties } from "react";
import type { PublicDesign } from "./PublicPortal";
import "../appearance-picker.css";

/**
 * A small picture of the public Trust Center in one of its designs, for the card that chooses it: the bar, the
 * introduction and how the sections are laid out. `accent` is the organisation's accent, so the picture follows the colour
 * chosen in the same form.
 */
export function PublicDesignThumb({ design, accent }: { design: PublicDesign; accent?: string }) {
  const vars = (accent ? { "--oc-thumb-accent": accent } : {}) as CSSProperties;
  return (
    <span className="oc-thumb oc-design-thumb" data-design={design} style={vars} aria-hidden="true">
      {design !== "sidebar" && (
        <span className="oc-design-thumb-bar">
          <i />
          <span className="oc-design-thumb-links"><b /><b /><b /></span>
        </span>
      )}
      {design === "classic" && (
        <span className="oc-design-thumb-body">
          <span className="oc-design-thumb-title" />
          <span className="oc-design-thumb-line" />
          <span className="oc-design-thumb-panel"><i /><i /><i /></span>
          <span className="oc-design-thumb-line" />
          <span className="oc-design-thumb-line" />
        </span>
      )}
      {design === "sidebar" && (
        <>
          <span className="oc-design-thumb-side"><i /><b /><b /><b /><b /></span>
          <span className="oc-design-thumb-body">
            <span className="oc-design-thumb-title" />
            <span className="oc-design-thumb-line" />
            <span className="oc-design-thumb-panel" />
            <span className="oc-design-thumb-line" />
            <span className="oc-design-thumb-line" />
          </span>
        </>
      )}
      {design === "grid" && (
        <span className="oc-design-thumb-body">
          <span className="oc-design-thumb-panel">
            <span className="oc-design-thumb-title" />
            <span className="oc-design-thumb-line" />
          </span>
          <span className="oc-design-thumb-panel" />
          <span className="oc-design-thumb-panel" />
          <span className="oc-design-thumb-panel" />
          <span className="oc-design-thumb-panel" />
        </span>
      )}
    </span>
  );
}
