import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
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
  web: "oc:markWeb",
};

const markSizeClass: Record<MarkSize, string> = {
  md: "oc-mark-md",
  lg: "oc-mark-lg",
};

/** A square tile that fills a mark's slot, with one glyph centred in it. */
function GlyphTile({ icon, size, title }: { icon: OcIconName; size: MarkSize; title?: string }) {
  return (
    <span className={`oc-mark-tile oc-mark-square ${markSizeClass[size]}`} aria-hidden="true" title={title}>
      <Icon icon={icon} size={size === "lg" ? "sm" : "xsm"} color="secondary" />
    </span>
  );
}

function MarkSymbol({ mark, size, lazy, title, placeholder }: { mark: MarkForm; placeholder?: boolean; size: MarkSize; lazy: boolean; title?: string }) {
  switch (mark.form) {
    case "file":
      // HTML img width/height attributes require non-negative integers; manifest.ts keeps each file's exact dimensions.
      return (
        <span className={`oc-mark-slot oc-mark-square ${markSizeClass[size]}`} title={title}>
          {mark.assets.map(({ asset, url }) => (
            <img key={asset.file} src={url} alt="" width={Math.round(asset.width)} height={Math.round(asset.height)} className="oc-mark-image" data-appearance={asset.theme} loading={lazy ? "lazy" : undefined}
              data-pending={placeholder || undefined}
              onLoad={placeholder ? (event) => { delete event.currentTarget.dataset.pending; } : undefined} />
          ))}
        </span>
      );
    case "monogram":
      return (
        <span className={`oc-mark-tile ${markSizeClass[size]}`} aria-hidden="true" title={title}>
          <Text type="supporting" color="primary">{mark.text}</Text>
        </span>
      );
    case "tile":
      return <GlyphTile icon={tileGlyphs[mark.tile]} size={size} title={title} />;
    case "fallback":
      return <GlyphTile icon="oc:markFallback" size={size} title={title} />;
  }
}

/**
 * A framework's, connector's or catalog vendor's mark, then its name. The mark is what the manifest decides:
 * the owner's own file, our own text tile (a framework whose owner publishes no logo), or our own glyph tile
 * (a connector whose owner offers no file). Every owner file and glyph tile sits in a fixed square slot of one
 * size, the file fitted centred inside it one token step smaller without changing its proportions, so every name
 * in a Frameworks or Connectors list starts at the same place. The mark is level with the name's first line, and
 * a name that wraps continues beside it (the stylesheet aligns them by their first baseline). An id the manifest
 * does not know draws a neutral tile; a null id reserves the same tile for a vendor without a logo.
 * The name is always shown, so the mark is hidden from assistive technology. `children` is the name as the
 * screen draws it: text, a link or a heading. `inline` draws spans, for a name that sits inside a heading an
 * Astryx component renders, such as a drawer's title. `lazy` lets the browser fetch the files of a long list as its
 * rows come near the screen, and never the other appearance's file; a short list leaves it off.
 */
export function Mark({ kind, id, size = "md", inline = false, lazy = false, placeholder = false, label, children }: {
  kind: MarkKind;
  id: string | null;
  /** Keep a neutral tile in the slot until the visible logo loads. */
  placeholder?: boolean;
  size?: MarkSize;
  inline?: boolean;
  lazy?: boolean;
  /**
   * The owner's name, where the row does not write it out because the mark already shows it (a test's or check's
   * provider): shown on hover over the mark and read after the name by assistive technology.
   */
  label?: string;
  children: ReactNode;
}) {
  const mark: MarkForm = id === null ? { form: "fallback" } : resolveMarkForm(kind, id, assetUrls);
  const Name = inline ? "span" : "div";
  return (
    <HStack as={inline ? "span" : undefined} gap={2} vAlign="start" wrap="wrap" className="oc-mark" data-mark={mark.form} data-size={size}>
      <MarkSymbol mark={mark} size={size} lazy={lazy} title={label} placeholder={placeholder} />
      <Name className="oc-mark-name">{children}{label && <VisuallyHidden>{`, ${label}`}</VisuallyHidden>}</Name>
    </HStack>
  );
}

/**
 * A framework's mark alone, for a tile whose name is written under it (the public Trust Center's framework tiles).
 * The name stands beside or under it, so the mark is hidden from assistive technology. With no id (a framework the
 * organisation imported) it is the neutral tile. `lazy` leaves a mark that is not shown at this width unread.
 */
export function MarkEmblem({ kind, id, lazy = false }: { kind: MarkKind; id: string | null; lazy?: boolean }) {
  const mark: MarkForm = id === null ? { form: "fallback" } : resolveMarkForm(kind, id, assetUrls);
  return (
    <span className="oc-mark-emblem" data-mark={mark.form} aria-hidden="true">
      <MarkSymbol mark={mark} size="lg" lazy={lazy} />
    </span>
  );
}
