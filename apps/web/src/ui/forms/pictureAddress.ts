/**
 * How a policy text names a picture kept with it: a Markdown image whose address is
 * `picture:<SHA-256>/<width>x<height>`, the size in CSS pixels (`policies/pictures.rs`).
 */
const ADDRESS = "picture:([0-9a-f]{64})/([1-9][0-9]{0,3})x([1-9][0-9]{0,3})";
const WHOLE_ADDRESS = new RegExp(`^${ADDRESS}$`);
const IN_TEXT = new RegExp(`!\\[([^\\]\\n]*)\\]\\(${ADDRESS}\\)`, "g");
/** The characters of a digest that tell two pictures apart when a text is shown as it is written. */
const SHORT_DIGEST = 8;

/** The picture an image address names, and where the policy library serves it; `null` for any other address. */
export function pictureNamed(address: string): { digest: string; width: number; height: number; address: string } | null {
  const [, digest, width, height] = WHOLE_ADDRESS.exec(address) ?? [];
  return digest ? { digest, width: Number(width), height: Number(height), address: `/api/program/policy-pictures/${digest}` } : null;
}

/** `text` without the images that are pictures kept with it. */
export function withoutPictures(text: string): string {
  return text.replace(IN_TEXT, "");
}

/** `text` with each picture as its description and the start of its digest, for showing a text as it is written. */
export function withShortPictures(text: string): string {
  return text.replace(IN_TEXT, (_, description: string, digest: string) => `[${[description, digest.slice(0, SHORT_DIGEST)].filter(Boolean).join(", ")}]`);
}
