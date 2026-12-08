import {
  connectorMarks as shippedConnectorMarks, frameworkMarks as shippedFrameworkMarks, markAssets as shippedMarkAssets, scannerMarks as shippedScannerMarks, vendorMarks as shippedVendorMarks,
  type ConnectorMark, type ConnectorTile, type FrameworkMark, type MarkAsset, type MarkKind, type ScannerMark, type VendorMark,
} from "./manifest";

/** What is drawn before the name. `fallback` is an id the manifest does not know, or a file it cannot draw. */
export type MarkForm =
  | { form: "file"; assets: { asset: MarkAsset; url: string }[] }
  | { form: "monogram"; text: string }
  | { form: "tile"; tile: ConnectorTile }
  | { form: "fallback" };

/** The decisions and files `resolveMarkForm` reads. The release's own are the default. */
export type MarkManifest = {
  frameworkMarks: Record<string, FrameworkMark>;
  connectorMarks: Record<string, ConnectorMark>;
  vendorMarks: Record<string, VendorMark>;
  scannerMarks: Record<string, ScannerMark>;
  markAssets: MarkAsset[];
};

const shipped: MarkManifest = {
  frameworkMarks: shippedFrameworkMarks,
  connectorMarks: shippedConnectorMarks,
  vendorMarks: shippedVendorMarks,
  scannerMarks: shippedScannerMarks,
  markAssets: shippedMarkAssets,
};

/**
 * The files that draw one mark in either appearance: one file for any appearance, or one for light and one for
 * dark. A missing appearance, a doubled one, or a file for any appearance beside another would draw nothing, or
 * two marks, so none of them draws.
 */
export function drawableAssets<T extends { theme: MarkAsset["theme"] }>(assets: readonly T[]): T[] | null {
  const themes = assets.map((asset) => asset.theme).sort().join(",");
  return themes === "any" || themes === "dark,light" ? [...assets] : null;
}

/**
 * The manifest's decision for one id, with the files it draws. `urls` holds the files the build ships, by their
 * path in the asset set. A decision whose files are missing, or do not cover both appearances, is a fallback,
 * never a broken image and never a row with no mark in one appearance.
 */
export function resolveMarkForm(kind: MarkKind, id: string, urls: Readonly<Record<string, string>>, manifest: MarkManifest = shipped): MarkForm {
  const marks: Record<string, { decision: string; text?: string; tile?: ConnectorTile }> =
    kind === "framework" ? manifest.frameworkMarks
      : kind === "connector" ? manifest.connectorMarks
        : kind === "scanner" ? manifest.scannerMarks
          : manifest.vendorMarks;
  const mark = Object.hasOwn(marks, id) ? marks[id] : undefined;
  if (!mark) return { form: "fallback" };
  if (mark.decision === "monogram" && mark.text) return { form: "monogram", text: mark.text };
  if (mark.decision === "tile" && mark.tile) return { form: "tile", tile: mark.tile };
  const listed = drawableAssets(manifest.markAssets.filter((asset) => asset.kind === kind && asset.id === id));
  const assets = (listed ?? []).map((asset) => ({ asset, url: urls[`./assets/${asset.file}`] }));
  const drawn = assets.filter((item): item is { asset: MarkAsset; url: string } => typeof item.url === "string");
  return listed && drawn.length === assets.length ? { form: "file", assets: drawn } : { form: "fallback" };
}
