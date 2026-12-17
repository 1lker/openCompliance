import { useState } from "react";
import "../shell.css";

/**
 * The product's glyph: an open ring that reads as both O and C, and the dot that closes it. Both take the ink of the
 * text around it; inside the product mark the dot takes the member's accent. The size is the caller's.
 */
export function ProductGlyph({ size = 14 }: { size?: number }) {
  return (
    <svg className="oc-product-glyph" width={size} height={size} viewBox="0 0 64 64" fill="none" aria-hidden="true">
      <path d="M51.41 27.16A20 20 0 1 1 36.84 12.59" stroke="currentColor" strokeWidth="9.5" />
      <circle className="oc-product-glyph-dot" cx="46.14" cy="17.86" r="6" fill="currentColor" />
    </svg>
  );
}

/**
 * The product mark, beside the product name in the sidebar, the compact top bar, the sign-in bar and the first run:
 * the ring in the text's ink and the dot in the accent the member chose.
 */
export function WorkspaceBrandMark() {
  return (
    <span className="oc-brand-mark" aria-hidden="true">
      <ProductGlyph size={24} />
    </span>
  );
}

/**
 * The workspace's mark: its uploaded logo in the product mark's tile, or the product mark while it has none, and also
 * when the image cannot be read. The workspace's name stands beside it, so the image carries no text of its own.
 */
export function WorkspaceLogoMark({ src }: { src?: string }) {
  const [failed, setFailed] = useState<string>();
  if (!src || failed === src) return <WorkspaceBrandMark />;
  return (
    <span className="oc-brand-mark oc-brand-logo" aria-hidden="true">
      <img src={src} alt="" onError={() => setFailed(src)} />
    </span>
  );
}
