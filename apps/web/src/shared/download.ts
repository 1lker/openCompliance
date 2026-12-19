/** How long a download's object URL stays alive after the click, so the browser can start reading it. */
export const OBJECT_URL_REVOKE_DELAY_MS = 1_000;

/** Hands a blob to the browser as a downloaded file named `filename`. */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
  }
}
