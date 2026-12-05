import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import "../icons";
import "../ui.css";
import { connectorMarks, frameworkMarks, markAssets, type MarkAsset, type MarkKind } from "./manifest";

/**
 * The two size steps: `md` beside body text in a row, `lg` beside a record's title. They are an Astryx
 * icon's `md` and `lg` steps, so a mark is as tall as an icon would be in the same place.
 */
export type MarkSize = "md" | "lg";

/** What is drawn before the name. `fallback` is an id the manifest does not know. */
export type MarkForm =
  | { form: "file"; assets: { asset: MarkAsset; url: string }[] }
  | { form: "monogram"; text: string }
  | { form: "name-only" }
  | { form: "fallback" };

// `no-inline` keeps each file a file of its own in the build: Vite would otherwise fold a small SVG into the bundle as a rewritten data URI.
const assetUrls = import.meta.glob<string>("./assets/*", { eager: true, query: "?url&no-inline", import: "default" });

function entry(kind: MarkKind, id: string) {
  const marks: Record<string, { decision: string; text?: string }> = kind === "framework" ? frameworkMarks : connectorMarks;
  return Object.hasOwn(marks, id) ? marks[id] : undefined;
}

/** The manifest's decision for one id, with the files it draws. A decision whose files are missing is a fallback, never a broken image. */
export function markForm(kind: MarkKind, id: string): MarkForm {
  const mark = entry(kind, id);
  if (!mark) return { form: "fallback" };
  if (mark.decision === "monogram" && mark.text) return { form: "monogram", text: mark.text };
  if (mark.decision === "name-only") return { form: "name-only" };
  const assets = markAssets
    .filter((asset) => asset.kind === kind && asset.id === id)
    .map((asset) => ({ asset, url: assetUrls[`./assets/${asset.file}`] }))
    .filter((item): item is { asset: MarkAsset; url: string } => typeof item.url === "string");
  return assets.length > 0 ? { form: "file", assets } : { form: "fallback" };
}

function MarkSymbol({ mark, size }: { mark: MarkForm; size: MarkSize }) {
  switch (mark.form) {
    case "file":
      return mark.assets.map(({ asset, url }) => (
        <img key={asset.file} src={url} alt="" className={`oc-mark-image oc-mark-${size}`} data-appearance={asset.theme} />
      ));
    case "monogram":
      return (
        <span className={`oc-mark-tile oc-mark-${size}`} aria-hidden="true">
          <Text type="supporting">{mark.text}</Text>
        </span>
      );
    case "fallback":
      return (
        <span className={`oc-mark-tile oc-mark-square oc-mark-${size}`} aria-hidden="true">
          <Icon icon="oc:markFallback" size={size === "lg" ? "sm" : "xsm"} color="secondary" />
        </span>
      );
    case "name-only":
      return null;
  }
}

/**
 * A framework's or a connector's mark, then its name. The mark follows the owner's rules as the manifest
 * records them: the owner's own file, our own text tile, or nothing beside the name. An id the manifest
 * does not know draws a neutral tile. The name is always shown, so the mark is hidden from assistive
 * technology. `children` is the name as the screen draws it: text, a link or a heading.
 */
export function Mark({ kind, id, size = "md", children }: {
  kind: MarkKind;
  id: string;
  size?: MarkSize;
  children: ReactNode;
}) {
  const mark = markForm(kind, id);
  return (
    <HStack gap={2} vAlign="center" wrap="wrap" className="oc-mark" data-mark={mark.form}>
      <MarkSymbol mark={mark} size={size} />
      <div className="oc-mark-name">{children}</div>
    </HStack>
  );
}
