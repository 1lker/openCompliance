import { withRequestTimeout } from "../../shared/timeouts";

/**
 * How a policy text names a picture kept with it: a Markdown image whose address is
 * `picture:<SHA-256>/<width>x<height>`, the size in CSS pixels (`policies/pictures.rs`).
 */
const ADDRESS = "picture:([0-9a-f]{64})/([1-9][0-9]{0,3})x([1-9][0-9]{0,3})";
const WHOLE_ADDRESS = new RegExp(`^${ADDRESS}$`);
const IN_TEXT = new RegExp(`!\\[([^\\]\\n]*)\\]\\(${ADDRESS}\\)`, "g");
/** The characters of a digest that tell two pictures apart when a text is shown as it is written. */
const SHORT_DIGEST = 8;

/** The picture an image address names; `null` for any other address. */
export function pictureNamed(address: string): { digest: string; width: number; height: number } | null {
  const [, digest, width, height] = WHOLE_ADDRESS.exec(address) ?? [];
  return digest ? { digest, width: Number(width), height: Number(height) } : null;
}

/**
 * Reads a picture from the policy library as an address an image can show, to be revoked after use. An image that
 * loaded the picture itself would go without what `main.tsx` adds to the requests of an embedded page.
 */
export async function readPicture(digest: string, signal: AbortSignal): Promise<string> {
  const response = await fetch(`/api/program/policy-pictures/${digest}`, { signal: withRequestTimeout(signal) });
  if (!response.ok) throw new Error(`Policy picture answered ${response.status}`);
  return URL.createObjectURL(await response.blob());
}

/** `text` without the images that are pictures kept with it. */
export function withoutPictures(text: string): string {
  return text.replace(IN_TEXT, "");
}

/** `text` with each picture as its description and the start of its digest, for showing a text as it is written. */
export function withShortPictures(text: string): string {
  return text.replace(IN_TEXT, (_, description: string, digest: string) => `[${[description, digest.slice(0, SHORT_DIGEST)].filter(Boolean).join(", ")}]`);
}
