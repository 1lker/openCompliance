import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { connectionEffort } from "../src/connectors/connectionEffort";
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

test("catalogue credentials match the fields accepted by each Connect form", () => {
  const registry = readFileSync(new URL("../../api/crates/connectors/src/saved_settings/registry.rs", import.meta.url), "utf8");
  const labels: Record<string, string> = {};
  for (const form of registry.split("connection!(").slice(1)) {
    const provider = form.trim().split(",")[0]!.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
    labels[provider] = [...form.matchAll(/(optional_)?secret\(\s*"[^"]+",\s*"([^"]+)"/g)]
      .map(([, optional, label]) => optional ? `${label} (optional)` : label).join(", ");
  }
  const { email_domain, people_joins, ...forms } = connectionEffort;
  expect(email_domain).toBe(people_joins);
  expect(forms).toEqual(labels);
});
