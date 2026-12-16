import { i18n } from "../../i18n";
import { TRUST_CENTER_FAVICON_MAX_BYTES } from "../types";

const translate = i18n.getFixedT(null, "trust-center");

/** The file as base64, without the `data:` prefix. */
export async function readBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function isPngOrIco(file: File): Promise<boolean> {
  const head = new Uint8Array(await file.slice(0, 8).arrayBuffer());
  const png = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a].every((byte, index) => head[index] === byte);
  const ico = head[0] === 0 && head[1] === 0 && head[2] === 1 && head[3] === 0;
  return png || ico;
}

/** The favicon file as base64, or what is wrong with it. */
export async function readFavicon(file: File): Promise<{ favicon: string } | { problem: string }> {
  if (file.size > TRUST_CENTER_FAVICON_MAX_BYTES) return { problem: translate("icon.size") };
  try {
    if (!(await isPngOrIco(file))) return { problem: translate("icon.type") };
    return { favicon: await readBase64(file) };
  } catch {
    return { problem: translate("icon.failed") };
  }
}
