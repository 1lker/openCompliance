import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import "../icons";
import type { OcIconName } from "../icons";
import "../ui.css";
import { resolveMarkForm, type MarkForm } from "./form";
import type { ConnectorTile, MarkKind } from "./manifest";

/**
 * The two size steps: `md` beside body text in a row, `lg` beside a record's title. They are an Astryx
 * icon's `md` and `lg` steps, so a mark is as tall as an icon would be in the same place.
 */
export type MarkSize = "md" | "lg";

// `no-inline` keeps each file a file of its own in the build: Vite would otherwise fold a small SVG into the bundle as a rewritten data URI.
const assetUrls = import.meta.glob<string>("./assets/*", { eager: true, query: "?url&no-inline", import: "default" });

/** The glyph of each connector tile: one of our own icons for what the connector reads, never an owner's mark. */
const tileGlyphs: Record<ConnectorTile, OcIconName> = {
  code: "oc:markCode",
  directory: "oc:markDirectory",
  cloud: "oc:markCloud",
  chat: "oc:markChat",
  mail: "oc:markMail",
};

/** A square tile that fills a connector's slot, with one glyph centred in it. */
function GlyphTile({ icon, size }: { icon: OcIconName; size: MarkSize }) {
  return (
    <span className={`oc-mark-tile oc-mark-square oc-mark-${size}`} aria-hidden="true">
      <Icon icon={icon} size={size === "lg" ? "sm" : "xsm"} color="secondary" />
    </span>
  );
}

function MarkSymbol({ kind, mark, size }: { kind: MarkKind; mark: MarkForm; size: MarkSize }) {
  switch (mark.form) {
    case "file":
      // A connector's file sits in the square slot every connector shares; a framework's file is as high as the step and as wide as the file is, like a framework's text tile.
      return (
        <span className={`oc-mark-slot ${kind === "connector" ? "oc-mark-square " : ""}oc-mark-${size}`}>
          {mark.assets.map(({ asset, url }) => (
            <img key={asset.file} src={url} alt="" width={asset.width} height={asset.height} className="oc-mark-image" data-appearance={asset.theme} />
          ))}
        </span>
      );
    case "monogram":
      return (
        <span className={`oc-mark-tile oc-mark-${size}`} aria-hidden="true">
          <Text type="supporting" color="primary">{mark.text}</Text>
        </span>
      );
    case "tile":
      return <GlyphTile icon={tileGlyphs[mark.tile]} size={size} />;
    case "fallback":
      return <GlyphTile icon="oc:markFallback" size={size} />;
  }
}

/**
 * A framework's or a connector's mark, then its name. The mark is what the manifest decides: the owner's own
 * file, our own text tile (a framework whose owner publishes no logo), or our own glyph tile (a connector whose
 * owner offers no file). A connector's mark is always a square slot of one size, the file one token step smaller
 * inside it, so every connector name in a list starts at the same place; a framework's file is as wide as it is
 * drawn, like its text tile. The mark is level with the name's first line, and a name
 * that wraps continues beside it (the stylesheet aligns them by their first baseline). An id the manifest does
 * not know draws a neutral tile.
 * The name is always shown, so the mark is hidden from assistive technology. `children` is the name as the
 * screen draws it: text, a link or a heading. `inline` draws spans, for a name that sits inside a heading an
 * Astryx component renders, such as a drawer's title.
 */
export function Mark({ kind, id, size = "md", inline = false, children }: {
  kind: MarkKind;
  id: string;
  size?: MarkSize;
  inline?: boolean;
  children: ReactNode;
}) {
  const mark = resolveMarkForm(kind, id, assetUrls);
  const Name = inline ? "span" : "div";
  return (
    <HStack as={inline ? "span" : undefined} gap={2} vAlign="start" wrap="wrap" className="oc-mark" data-mark={mark.form} data-size={size}>
      <MarkSymbol kind={kind} mark={mark} size={size} />
      <Name className="oc-mark-name">{children}</Name>
    </HStack>
  );
}
