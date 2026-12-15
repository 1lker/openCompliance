/**
 * The public example refuses every change with 403 `example_read_only`. Screens report a failed
 * save in their own words; this observer lets the shell also say why, once, in one place.
 */
const listeners = new Set<() => void>();
let installed = false;

/** Watches the app's own API calls for the public example's refusal. Safe to call more than once. */
export function observeReadOnlyRefusals() {
  if (installed || typeof window === "undefined" || typeof window.fetch !== "function") return;
  installed = true;
  const fetchFromWindow = window.fetch.bind(window);
  window.fetch = async (...args: Parameters<typeof fetch>) => {
    const response = await fetchFromWindow(...args);
    if (response.status === 403 && listeners.size > 0) {
      response
        .clone()
        .json()
        .then(
          (body: unknown) => {
            if (typeof body === "object" && body !== null && (body as { error?: unknown }).error === "example_read_only") {
              for (const listener of listeners) listener();
            }
          },
          () => {},
        );
    }
    return response;
  };
}

/** Calls `listener` each time the public example refuses a change. Returns the unsubscribe. */
export function onReadOnlyRefusal(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
