import { isAccessFailure } from "./rules";

/** Outcome of an interactive Render overlay mutation: distinguishes 401/403 access failures from success. */
export type RenderActionResult =
  | { kind: "ok" }
  | { kind: "access_failure" }
  | { kind: "error"; message: string };

/** Maps a rejected mutation error so 401/403 stays distinct from both success and inline form errors. */
export function renderFailureResult(error: unknown, mapError: (error: unknown) => string): RenderActionResult {
  if (isAccessFailure(error)) return { kind: "access_failure" };
  return { kind: "error", message: mapError(error) };
}

/** Only a succeeded mutation closes its drawer or dialog; 401/403 and form errors keep overlay state intact. */
export function shouldCloseRenderOverlay(result: RenderActionResult): boolean {
  return result.kind === "ok";
}

/** Inline error banner text for a drawer or dialog; empty on success or delegated 401/403 access failures. */
export function renderOverlayError(result: RenderActionResult): string {
  return result.kind === "error" ? result.message : "";
}
