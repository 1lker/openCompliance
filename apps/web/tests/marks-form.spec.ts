import { expect, test } from "@playwright/test";
import { drawableAssets, resolveMarkForm, type MarkManifest } from "../src/ui/marks/form";
import { connectorMarks, frameworkMarks, markAssets, type ConnectorMark, type MarkAsset } from "../src/ui/marks/manifest";

const provenance = {
  owner: "Example owner", sourceUrl: "https://example.test/files", guidelinesUrl: "https://example.test/rules", rule: "Black or white only.",
  checkedOn: "2026-12-05",
};
const fileDecision: ConnectorMark = { ...provenance, decision: "file", researchId: "github", researchDecision: "use-monochrome-mark" };
const asset = (file: string, theme: MarkAsset["theme"], id = "github"): MarkAsset => ({ ...provenance, file, kind: "connector", id, theme, width: 98, height: 96 });
const light = asset("mark-black.svg", "light");
const dark = asset("mark-white.svg", "dark");
const any = asset("mark-any.svg", "any");
const urls = { "./assets/mark-black.svg": "/assets/mark-black.svg", "./assets/mark-white.svg": "/assets/mark-white.svg", "./assets/mark-any.svg": "/assets/mark-any.svg" };

/** A manifest of one connector, GitHub, decided as a file with these assets. */
const manifestOf = (assets: MarkAsset[]): MarkManifest => ({ frameworkMarks, connectorMarks: { github: fileDecision }, markAssets: assets });
const formOf = (assets: MarkAsset[], available: Record<string, string> = urls) => resolveMarkForm("connector", "github", available, manifestOf(assets));

test("every connector decided as a file ships a file for each appearance, and no more", () => {
  for (const [provider, mark] of Object.entries(connectorMarks)) {
    if (mark.decision !== "file") continue;
    expect(drawableAssets(markAssets.filter((item) => item.kind === "connector" && item.id === provider)), provider).not.toBeNull();
  }
});

test("a file decision draws only when its files cover both appearances once each", () => {
  expect(drawableAssets([light, dark])).toEqual([light, dark]);
  expect(drawableAssets([dark, light])).toEqual([dark, light]);
  expect(drawableAssets([any])).toEqual([any]);
  for (const incomplete of [[], [light], [dark], [light, light], [dark, dark], [light, dark, light], [any, light], [any, dark], [any, any], [light, dark, any]]) {
    expect(drawableAssets(incomplete), incomplete.map((item) => item.theme).join(",")).toBeNull();
  }
});

test("a file decision with a missing appearance, a missing file or a doubled one falls back, and never half-draws", () => {
  expect(formOf([light, dark])).toMatchObject({ form: "file", assets: [{ url: "/assets/mark-black.svg" }, { url: "/assets/mark-white.svg" }] });
  expect(formOf([any])).toMatchObject({ form: "file", assets: [{ url: "/assets/mark-any.svg" }] });

  // The manifest lists one appearance only.
  expect(formOf([light])).toEqual({ form: "fallback" });
  expect(formOf([dark])).toEqual({ form: "fallback" });
  expect(formOf([light, light])).toEqual({ form: "fallback" });
  // The manifest lists both, and the build holds only one of the files.
  expect(formOf([light, dark], { "./assets/mark-black.svg": "/assets/mark-black.svg" })).toEqual({ form: "fallback" });
  expect(formOf([light, dark], { "./assets/mark-white.svg": "/assets/mark-white.svg" })).toEqual({ form: "fallback" });
  expect(formOf([light, dark], {})).toEqual({ form: "fallback" });
  // The manifest lists no file for the decision.
  expect(formOf([])).toEqual({ form: "fallback" });
  // A file for another id does not count.
  expect(formOf([asset("mark-black.svg", "light", "slack"), asset("mark-white.svg", "dark", "slack")])).toEqual({ form: "fallback" });
});

test("a monogram, a name alone and an unknown id draw as their decisions say", () => {
  const manifest = manifestOf([]);
  expect(resolveMarkForm("framework", "aicpa-soc2-security", {}, manifest)).toEqual({ form: "monogram", text: "SOC 2" });
  expect(resolveMarkForm("connector", "github", {}, { ...manifest, connectorMarks: { github: { ...fileDecision, decision: "name-only" } } })).toEqual({ form: "name-only" });
  for (const id of ["northwind-vendor-security", "", "constructor", "__proto__", "toString"]) {
    expect(resolveMarkForm("framework", id, urls, manifest), id).toEqual({ form: "fallback" });
    expect(resolveMarkForm("connector", id, urls, manifest), id).toEqual({ form: "fallback" });
  }
});
