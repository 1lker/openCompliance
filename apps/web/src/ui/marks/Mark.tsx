import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import "../icons";
import "../ui.css";
import { resolveMarkForm, type MarkForm } from "./form";
import type { MarkKind } from "./manifest";

/**
 * The two size steps: `md` beside body text in a row, `lg` beside a record's title. They are an Astryx
 * icon's `md` and `lg` steps, so a mark is as tall as an icon would be in the same place.
 */
export type MarkSize = "md" | "lg";

// `no-inline` keeps each file a file of its own in the build: Vite would otherwise fold a small SVG into the bundle as a rewritten data URI.
const assetUrls = import.meta.glob<string>("./assets/*", { eager: true, query: "?url&no-inline", import: "default" });

function MarkSymbol({ mark, size }: { mark: MarkForm; size: MarkSize }) {
  switch (mark.form) {
    case "file":
      return mark.assets.map(({ asset, url }) => (
        <img key={asset.file} src={url} alt="" width={asset.width} height={asset.height} className={`oc-mark-image oc-mark-${size}`} data-appearance={asset.theme} />
      ));
    case "monogram":
      return (
        <span className={`oc-mark-tile oc-mark-${size}`} aria-hidden="true">
          <Text type="supporting" color="primary">{mark.text}</Text>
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
 * technology. `children` is the name as the screen draws it: text, a link or a heading. `inline` draws spans, for
 * a name that sits inside a heading an Astryx component renders, such as a drawer's title.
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
    <HStack as={inline ? "span" : undefined} gap={2} vAlign="center" wrap="wrap" className="oc-mark" data-mark={mark.form} data-size={size}>
      <MarkSymbol mark={mark} size={size} />
      <Name className="oc-mark-name">{children}</Name>
    </HStack>
  );
}
