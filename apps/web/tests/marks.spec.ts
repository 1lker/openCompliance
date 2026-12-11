import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import { markAssets } from "../src/ui/marks/manifest";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const assetsDir = join(webRoot, "src/ui/marks/assets");

/** The size a file says it is: an SVG's view box (or its width and height), a PNG's pixel size. */
function sizeOf(file: string, bytes: Buffer) {
  if (file.endsWith(".png")) return { width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20) };
  const root = /<svg\b[^>]*>/.exec(bytes.toString("utf8"))?.[0] ?? "";
  const box = /viewBox="\s*[-\d.]+[\s,]+[-\d.]+[\s,]+([\d.]+)[\s,]+([\d.]+)\s*"/.exec(root);
  if (box) return { width: Number(box[1]), height: Number(box[2]) };
  return { width: Number(/\swidth="([\d.]+)/.exec(root)?.[1]), height: Number(/\sheight="([\d.]+)/.exec(root)?.[1]) };
}

test("each entry carries its file's own size, and no file holds a script, an event handler or a reference outside itself", () => {
  expect(markAssets.length).toBeGreaterThan(0);
  for (const asset of markAssets) {
    const bytes = readFileSync(join(assetsDir, asset.file));
    const size = sizeOf(asset.file, bytes);
    expect(size.width, asset.file).toBeCloseTo(asset.width, 2);
    expect(size.height, asset.file).toBeCloseTo(asset.height, 2);
    if (!asset.file.endsWith(".svg")) continue;
    const text = bytes.toString("utf8");
    expect(text, asset.file).not.toMatch(/<script|<foreignObject|<image|<iframe|<use\b[^>]*href=["'](?!#)|\son[a-z]+\s*=|javascript:|@import|url\(\s*["']?(?!#)/i);
    expect(text, asset.file).not.toMatch(/\s(?:xlink:)?href\s*=\s*["'](?!#)/i);
  }
});
