import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { providerDisplay } from "../src/connectors/providerDisplay";

const guide = readFileSync(new URL("../../../docs/connector-setup.md", import.meta.url), "utf8");

/** The anchor GitHub gives each heading of a Markdown file: lower case, punctuation dropped, spaces as hyphens, repeats numbered. */
function headingAnchors(markdown: string) {
  const anchors = new Set<string>();
  const seen = new Map<string, number>();
  let inFence = false;
  for (const line of markdown.split(/\r?\n/)) {
    if (/^\s*(```|~~~)/.test(line)) inFence = !inFence;
    const heading = inFence ? undefined : /^#{1,6}\s+(.+?)\s*#*\s*$/.exec(line)?.[1];
    if (!heading) continue;
    const base = heading.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, "").replace(/\s/g, "-");
    const repeats = seen.get(base) ?? 0;
    seen.set(base, repeats + 1);
    anchors.add(repeats === 0 ? base : `${base}-${repeats}`);
  }
  return anchors;
}

test("every connector's setup guide anchor is a heading of the guide", () => {
  const anchors = headingAnchors(guide);
  for (const [provider, display] of Object.entries(providerDisplay)) {
    const anchor = display.setup.guideAnchor;
    if (anchor === null) continue;
    expect(anchors.has(anchor), `${provider} points at #${anchor}, which is not a heading of docs/connector-setup.md`).toBe(true);
  }
});
