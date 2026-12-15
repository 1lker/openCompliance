import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import { drawableAssets, resolveMarkForm, type MarkManifest } from "../src/ui/marks/form";
import { connectorMarks, frameworkMarks, markAssets, scannerMarks, vendorMarks, type ConnectorMark, type MarkAsset, type ScannerMark, type VendorMark } from "../src/ui/marks/manifest";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const shippedFrameworks = readdirSync(join(webRoot, "../api/framework-packs"))
  .filter((name) => name.endsWith(".json"))
  .map((name) => (JSON.parse(readFileSync(join(webRoot, "../api/framework-packs", name), "utf8")) as { framework: string }).framework);
const connectorProviders = (JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as {
  components: { schemas: { ConnectorProvider: { enum: string[] } } };
}).components.schemas.ConnectorProvider.enum;
const nonBrandConnectors = new Set(["email_domain", "people_joins"]);
const ownedConnectors = connectorProviders.filter((provider) => !nonBrandConnectors.has(provider));
const connectorRecords: Record<string, ConnectorMark> = connectorMarks;
// Shipped frameworks whose owner offers its logo only to its own programmes and licensees: they keep our text tile,
// and the manifest's rule says why.
const textTileFrameworks = new Set(["ca-pipeda", "pci-dss"]);
const shippedFileFrameworks = shippedFrameworks.filter((framework) => !textTileFrameworks.has(framework));

const provenance = {
  owner: "Example owner", sourceUrl: "https://example.test/files", guidelinesUrl: "https://example.test/rules", rule: "Black or white only.",
  checkedOn: "2026-12-05",
};
const fileDecision: ConnectorMark = { ...provenance, decision: "file", tile: "code", researchId: "github", researchDecision: "use-monochrome-mark" };
const asset = (file: string, theme: MarkAsset["theme"], id = "github"): MarkAsset => ({ ...provenance, file, kind: "connector", id, theme, width: 98, height: 96 });
const light = asset("mark-black.svg", "light");
const dark = asset("mark-white.svg", "dark");
const any = asset("mark-any.svg", "any");
const urls = { "./assets/mark-black.svg": "/assets/mark-black.svg", "./assets/mark-white.svg": "/assets/mark-white.svg", "./assets/mark-any.svg": "/assets/mark-any.svg" };

/** A manifest of one connector, GitHub, decided as a file with these assets. */
const manifestOf = (assets: MarkAsset[]): MarkManifest => ({ frameworkMarks, connectorMarks: { github: fileDecision }, vendorMarks, scannerMarks, markAssets: assets });
const formOf = (assets: MarkAsset[], available: Record<string, string> = urls) => resolveMarkForm("connector", "github", available, manifestOf(assets));

test("every owned connector and every shipped framework whose owner allows its logo is decided as a file and ships a file for each appearance, and no more", () => {
  const connectorFileIds = Object.entries(connectorMarks).filter(([, mark]) => mark.decision === "file").map(([provider]) => provider);
  expect(ownedConnectors.length).toBeGreaterThan(0);
  expect(connectorFileIds.sort()).toEqual([...ownedConnectors].sort());
  for (const provider of connectorFileIds) {
    expect(drawableAssets(markAssets.filter((item) => item.kind === "connector" && item.id === provider)), provider).not.toBeNull();
  }
  const frameworkFileIds = Object.entries(frameworkMarks).filter(([, mark]) => mark.decision === "file").map(([framework]) => framework);
  expect(shippedFrameworks.length).toBeGreaterThan(0);
  expect(frameworkFileIds).toEqual(expect.arrayContaining(shippedFileFrameworks));
  for (const framework of textTileFrameworks) {
    expect(shippedFrameworks, framework).toContain(framework);
    expect(frameworkMarks[framework]?.decision, framework).toBe("monogram");
  }
  for (const framework of frameworkFileIds) {
    expect(drawableAssets(markAssets.filter((item) => item.kind === "framework" && item.id === framework)), framework).not.toBeNull();
  }
  const vendorFileIds = Object.entries(vendorMarks).filter(([, mark]) => mark.decision === "file").map(([vendor]) => vendor);
  expect(vendorFileIds.length).toBeGreaterThan(0);
  for (const vendor of vendorFileIds) {
    expect(drawableAssets(markAssets.filter((item) => item.kind === "vendor" && item.id === vendor)), vendor).not.toBeNull();
  }
  const scannerFileIds = Object.entries(scannerMarks).filter(([, mark]) => mark.decision === "file").map(([scanner]) => scanner);
  expect(scannerFileIds.length).toBeGreaterThan(0);
  for (const scanner of scannerFileIds) {
    expect(drawableAssets(markAssets.filter((item) => item.kind === "scanner" && item.id === scanner)), scanner).not.toBeNull();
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

test("a monogram, a tile and an unknown id draw as their decisions say", () => {
  const manifest = manifestOf([]);
  // Withdrawing a framework's file is one word, and its row keeps its text tile.
  const soc2 = frameworkMarks["aicpa-soc2-security"]!;
  expect(resolveMarkForm("framework", "aicpa-soc2-security", urls, { ...manifest, frameworkMarks: { "aicpa-soc2-security": { ...soc2, decision: "monogram" } } })).toEqual({ form: "monogram", text: soc2.text });
  // Withdrawing GitHub's file is one word, and its row keeps its slot with the glyph for source code.
  expect(resolveMarkForm("connector", "github", urls, { ...manifest, connectorMarks: { github: { ...fileDecision, decision: "tile" } } })).toEqual({ form: "tile", tile: "code" });
  for (const id of ["northwind-vendor-security", "", "constructor", "__proto__", "toString"]) {
    expect(resolveMarkForm("framework", id, urls, manifest), id).toEqual({ form: "fallback" });
    expect(resolveMarkForm("connector", id, urls, manifest), id).toEqual({ form: "fallback" });
    expect(resolveMarkForm("vendor", id, urls, manifest), id).toEqual({ form: "fallback" });
    expect(resolveMarkForm("scanner", id, urls, manifest), id).toEqual({ form: "fallback" });
  }
});

test("every connector has the glyph for what it reads, only non-brand connectors stay a tile, and none is ever a bare name", () => {
  const kinds = {
    github: "code", azure_devops: "code", bitbucket: "code", gitlab: "code", jira: "code", linear: "code", snyk: "code",
    google_workspace: "directory", entra: "directory", okta: "directory", rippling: "directory", jumpcloud: "directory",
    intune: "directory", jamf_pro: "directory", kandji: "directory", fleet: "directory",
    crowdstrike_falcon: "directory", microsoft_defender_endpoint: "directory", sophos_central: "directory", knowbe4: "directory", onepassword: "directory",
    bamboohr: "directory", deel: "directory", people_joins: "directory",
    google_cloud: "cloud", azure: "cloud", aws: "cloud",
    supabase: "cloud", vercel: "cloud", cloudflare: "cloud", netlify: "cloud",
    heroku: "cloud", render: "cloud", digitalocean: "cloud", mongodb_atlas: "cloud", datadog: "cloud", pagerduty: "cloud", snowflake: "cloud",
    tenable_vm: "cloud", qualys_vmdr: "cloud",
    slack: "chat", email_domain: "mail",
  } as const;
  expect(Object.keys(connectorMarks).sort()).toEqual([...connectorProviders].sort());
  expect(Object.keys(connectorMarks).sort()).toEqual(Object.keys(kinds).sort());
  for (const [provider, tile] of Object.entries(kinds)) {
    const mark = connectorMarks[provider as keyof typeof connectorMarks];
    expect(mark.tile, provider).toBe(tile);
    const form = resolveMarkForm("connector", provider, {});
    if (nonBrandConnectors.has(provider)) {
      expect(mark.decision, provider).toBe("tile");
      expect(mark.researchDecision, provider).toBe("name-only");
      expect(form, provider).toEqual({ form: "tile", tile });
    } else {
      expect(mark.decision, provider).toBe("file");
      expect(mark.researchDecision, provider).toBe(provider === "github" ? "use-monochrome-mark" : "use-official-mark");
      // No file is among the URLs here, so a file decision cannot draw and falls back.
      expect(form, provider).toEqual({ form: "fallback" });
    }
  }
});

test("every shipped framework draws its owner's file unless its owner keeps the logo to licensees, every other framework draws its text tile, and none is ever a bare name", () => {
  const shipped = new Set(shippedFrameworks);
  expect(shipped.size).toBeGreaterThan(0);
  const available = Object.fromEntries(markAssets.map((asset) => [`./assets/${asset.file}`, `/assets/${asset.file}`]));
  for (const framework of shipped) {
    expect(Object.hasOwn(frameworkMarks, framework), framework).toBe(true);
    expect(frameworkMarks[framework]?.decision, framework).toBe(textTileFrameworks.has(framework) ? "monogram" : "file");
  }
  let fileCount = 0;
  for (const [framework, mark] of Object.entries(frameworkMarks)) {
    const form = resolveMarkForm("framework", framework, {});
    // No file is among the URLs here, so a file decision cannot draw and falls back; every other framework is its text tile.
    if (mark.decision === "file") {
      fileCount += 1;
      expect(form, framework).toEqual({ form: "fallback" });
      expect(resolveMarkForm("framework", framework, available), framework).toMatchObject({ form: "file" });
    } else {
      expect(shipped.has(framework) && !textTileFrameworks.has(framework), framework).toBe(false);
      expect(form, framework).toEqual({ form: "monogram", text: mark.text });
    }
  }
  expect(fileCount).toBeGreaterThanOrEqual(shippedFileFrameworks.length);
});

test("every owned connector draws its file once the build ships its files", () => {
  const available = Object.fromEntries(markAssets.map((asset) => [`./assets/${asset.file}`, `/assets/${asset.file}`]));
  expect(ownedConnectors.length).toBeGreaterThan(0);
  for (const provider of ownedConnectors) {
    expect(connectorRecords[provider]?.decision, provider).toBe("file");
    expect(resolveMarkForm("connector", provider, available), provider).toMatchObject({ form: "file" });
  }
});

test("every registered vendor mark draws its file once the build ships its files, and falls back when a file is missing", () => {
  const available = Object.fromEntries(markAssets.map((asset) => [`./assets/${asset.file}`, `/assets/${asset.file}`]));
  const vendorIds = Object.keys(vendorMarks);
  expect(vendorIds).toEqual(expect.arrayContaining(["posthog", "sentry", "resend"]));
  for (const vendor of vendorIds) {
    expect(vendorMarks[vendor]?.decision, vendor).toBe("file");
    expect(resolveMarkForm("vendor", vendor, {}), vendor).toEqual({ form: "fallback" });
    expect(resolveMarkForm("vendor", vendor, available), vendor).toMatchObject({ form: "file" });
  }
  const vendorDecision: VendorMark = { ...provenance, decision: "file" };
  const vendorLight: MarkAsset = { ...provenance, file: "mark-black.svg", kind: "vendor", id: "posthog", theme: "light", width: 65, height: 65 };
  const vendorDark: MarkAsset = { ...provenance, file: "mark-white.svg", kind: "vendor", id: "posthog", theme: "dark", width: 65, height: 65 };
  const customManifest = (assets: MarkAsset[]): MarkManifest => ({
    frameworkMarks,
    connectorMarks,
    vendorMarks: { posthog: vendorDecision },
    scannerMarks,
    markAssets: assets,
  });
  expect(resolveMarkForm("vendor", "posthog", urls, customManifest([vendorLight, vendorDark]))).toMatchObject({
    form: "file",
    assets: [{ url: "/assets/mark-black.svg" }, { url: "/assets/mark-white.svg" }],
  });
  expect(resolveMarkForm("vendor", "posthog", urls, customManifest([vendorLight]))).toEqual({ form: "fallback" });
  expect(resolveMarkForm("vendor", "posthog", { "./assets/mark-black.svg": "/assets/mark-black.svg" }, customManifest([vendorLight, vendorDark]))).toEqual({ form: "fallback" });
});

test("every registered scanner mark draws its file once the build ships its files, and falls back when a file is missing", () => {
  const available = Object.fromEntries(markAssets.map((asset) => [`./assets/${asset.file}`, `/assets/${asset.file}`]));
  const scannerIds = Object.keys(scannerMarks);
  expect(scannerIds).toEqual(expect.arrayContaining(["prowler"]));
  for (const scanner of scannerIds) {
    expect(scannerMarks[scanner]?.decision, scanner).toBe("file");
    expect(resolveMarkForm("scanner", scanner, {}), scanner).toEqual({ form: "fallback" });
    expect(resolveMarkForm("scanner", scanner, available), scanner).toMatchObject({ form: "file" });
  }
  const scannerDecision: ScannerMark = { ...provenance, decision: "file" };
  const scannerLight: MarkAsset = { ...provenance, file: "mark-black.svg", kind: "scanner", id: "prowler", theme: "light", width: 432.08, height: 396.77 };
  const scannerDark: MarkAsset = { ...provenance, file: "mark-white.svg", kind: "scanner", id: "prowler", theme: "dark", width: 432.08, height: 396.77 };
  const customManifest = (assets: MarkAsset[]): MarkManifest => ({
    frameworkMarks,
    connectorMarks,
    vendorMarks,
    scannerMarks: { prowler: scannerDecision },
    markAssets: assets,
  });
  expect(resolveMarkForm("scanner", "prowler", urls, customManifest([scannerLight, scannerDark]))).toMatchObject({
    form: "file",
    assets: [{ url: "/assets/mark-black.svg" }, { url: "/assets/mark-white.svg" }],
  });
  expect(resolveMarkForm("scanner", "prowler", urls, customManifest([scannerLight]))).toEqual({ form: "fallback" });
  expect(resolveMarkForm("scanner", "prowler", { "./assets/mark-black.svg": "/assets/mark-black.svg" }, customManifest([scannerLight, scannerDark]))).toEqual({ form: "fallback" });
});
