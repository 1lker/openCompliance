import { useState } from "react";
import "../shell.css";

/** The product mark: the check on an ink square, beside the product name in the rail, the compact top bar and the sign-in bar. */
export function WorkspaceBrandMark() {
  return (
    <span className="oc-brand-mark" aria-hidden="true">
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
        <path
          d="M3.25 8.5L6.25 11.5L12.75 4.75"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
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
